// This file is dual licensed under the terms of the Apache License, Version
// 2.0, and the BSD License. See the LICENSE file in the root of this repository
// for complete details.

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};

#[cfg(not(any(
    CRYPTOGRAPHY_IS_LIBRESSL,
    CRYPTOGRAPHY_IS_BORINGSSL,
    CRYPTOGRAPHY_IS_AWSLC
)))]
use foreign_types_shared::ForeignType;
use pyo3::types::PyAnyMethods;

use crate::backend::utils;
use crate::buf::CffiBuf;
use crate::error::{CryptographyError, CryptographyResult};
use crate::{exceptions, types};

// SM2 default user ID per GM/T 0009
#[cfg(not(any(
    CRYPTOGRAPHY_IS_LIBRESSL,
    CRYPTOGRAPHY_IS_BORINGSSL,
    CRYPTOGRAPHY_IS_AWSLC
)))]
const SM2_DEFAULT_ID: &[u8] = b"1234567812345678";

#[cfg(not(any(
    CRYPTOGRAPHY_IS_LIBRESSL,
    CRYPTOGRAPHY_IS_BORINGSSL,
    CRYPTOGRAPHY_IS_AWSLC
)))]
extern "C" {
    fn EVP_PKEY_CTX_set1_id(
        ctx: *mut openssl_sys::EVP_PKEY_CTX,
        id: *const std::ffi::c_void,
        id_len: std::os::raw::c_int,
    ) -> std::os::raw::c_int;
}

#[pyo3::pyclass(frozen, module = "cryptography.hazmat.bindings._rust.openssl.ec")]
pub(crate) struct ECPrivateKey {
    pkey: openssl::pkey::PKey<openssl::pkey::Private>,
    #[pyo3(get)]
    curve: pyo3::Py<pyo3::PyAny>,
}

#[pyo3::pyclass(frozen, module = "cryptography.hazmat.bindings._rust.openssl.ec")]
pub(crate) struct ECPublicKey {
    pkey: openssl::pkey::PKey<openssl::pkey::Public>,
    #[pyo3(get)]
    curve: pyo3::Py<pyo3::PyAny>,
}

fn curve_from_py_curve(
    py: pyo3::Python<'_>,
    py_curve: pyo3::Bound<'_, pyo3::PyAny>,
) -> CryptographyResult<openssl::ec::EcGroup> {
    if !py_curve.is_instance(&types::ELLIPTIC_CURVE.get(py)?)? {
        return Err(CryptographyError::from(
            pyo3::exceptions::PyTypeError::new_err("curve must be an EllipticCurve instance"),
        ));
    }

    let py_curve_name = py_curve.getattr(pyo3::intern!(py, "name"))?;
    let curve_name = &*py_curve_name.extract::<pyo3::pybacked::PyBackedStr>()?;
    let nid = match curve_name {
        "secp192r1" => openssl::nid::Nid::X9_62_PRIME192V1,
        "secp224r1" => openssl::nid::Nid::SECP224R1,
        "secp256r1" => openssl::nid::Nid::X9_62_PRIME256V1,
        "secp384r1" => openssl::nid::Nid::SECP384R1,
        "secp521r1" => openssl::nid::Nid::SECP521R1,

        "secp256k1" => openssl::nid::Nid::SECP256K1,

        #[cfg(not(CRYPTOGRAPHY_IS_BORINGSSL))]
        "brainpoolP224r1" => openssl::nid::Nid::BRAINPOOL_P224R1,
        #[cfg(not(CRYPTOGRAPHY_IS_BORINGSSL))]
        "brainpoolP256r1" => openssl::nid::Nid::BRAINPOOL_P256R1,
        #[cfg(not(CRYPTOGRAPHY_IS_BORINGSSL))]
        "brainpoolP320r1" => openssl::nid::Nid::BRAINPOOL_P320R1,
        #[cfg(not(CRYPTOGRAPHY_IS_BORINGSSL))]
        "brainpoolP384r1" => openssl::nid::Nid::BRAINPOOL_P384R1,
        #[cfg(not(CRYPTOGRAPHY_IS_BORINGSSL))]
        "brainpoolP512r1" => openssl::nid::Nid::BRAINPOOL_P512R1,

        #[cfg(not(any(
            CRYPTOGRAPHY_IS_LIBRESSL,
            CRYPTOGRAPHY_IS_BORINGSSL,
            CRYPTOGRAPHY_IS_AWSLC
        )))]
        "sm2" => openssl::nid::Nid::SM2,

        curve_name => {
            return Err(CryptographyError::from(
                exceptions::UnsupportedAlgorithm::new_err((
                    format!("Curve {curve_name} is not supported"),
                    exceptions::Reasons::UNSUPPORTED_ELLIPTIC_CURVE,
                )),
            ));
        }
    };

    Ok(openssl::ec::EcGroup::from_curve_name(nid).map_err(|_| {
        exceptions::UnsupportedAlgorithm::new_err((
            format!("Curve {curve_name} is not supported"),
            exceptions::Reasons::UNSUPPORTED_ELLIPTIC_CURVE,
        ))
    })?)
}

fn py_curve_from_curve<'p>(
    py: pyo3::Python<'p>,
    curve: &openssl::ec::EcGroupRef,
) -> CryptographyResult<pyo3::Bound<'p, pyo3::PyAny>> {
    assert!(curve.asn1_flag() != openssl::ec::Asn1Flag::EXPLICIT_CURVE);

    let name = curve.curve_name().unwrap().short_name()?;

    Ok(types::CURVE_TYPES.get(py)?.get_item(name)?)
}

fn check_key_infinity(
    ec: &openssl::ec::EcKeyRef<impl openssl::pkey::HasPublic>,
) -> CryptographyResult<()> {
    if ec.public_key().is_infinity(ec.group()) {
        return Err(CryptographyError::from(
            pyo3::exceptions::PyValueError::new_err(
                "Cannot load an EC public key where the point is at infinity",
            ),
        ));
    }
    Ok(())
}

#[pyo3::pyfunction]
fn curve_supported(py: pyo3::Python<'_>, py_curve: pyo3::Bound<'_, pyo3::PyAny>) -> bool {
    curve_from_py_curve(py, py_curve).is_ok()
}

pub(crate) fn private_key_from_pkey(
    py: pyo3::Python<'_>,
    pkey: &openssl::pkey::PKeyRef<openssl::pkey::Private>,
) -> CryptographyResult<ECPrivateKey> {
    let ec_key = pkey
        .ec_key()
        .map_err(|_| pyo3::exceptions::PyValueError::new_err("Invalid EC key"))?;
    let curve = py_curve_from_curve(py, ec_key.group())?;
    check_key_infinity(&ec_key)?;
    Ok(ECPrivateKey {
        pkey: pkey.to_owned(),
        curve: curve.into(),
    })
}

pub(crate) fn public_key_from_pkey(
    py: pyo3::Python<'_>,
    pkey: &openssl::pkey::PKeyRef<openssl::pkey::Public>,
) -> CryptographyResult<ECPublicKey> {
    let ec = pkey.ec_key()?;
    let curve = py_curve_from_curve(py, ec.group())?;

    ECPublicKey::new(pkey.to_owned(), curve.into())
}

#[pyo3::pyfunction]
#[pyo3(signature = (curve, backend=None))]
pub(crate) fn generate_private_key(
    py: pyo3::Python<'_>,
    curve: pyo3::Bound<'_, pyo3::PyAny>,
    backend: Option<pyo3::Bound<'_, pyo3::PyAny>>,
) -> CryptographyResult<ECPrivateKey> {
    let _ = backend;

    let ossl_curve = curve_from_py_curve(py, curve)?;
    let key = openssl::ec::EcKey::generate(&ossl_curve)?;
    let pkey = openssl::pkey::PKey::from_ec_key(key)?;

    Ok(ECPrivateKey {
        pkey,
        curve: py_curve_from_curve(py, &ossl_curve)?.into(),
    })
}

#[pyo3::pyfunction]
fn derive_private_key(
    py: pyo3::Python<'_>,
    py_private_value: &pyo3::Bound<'_, pyo3::types::PyInt>,
    py_curve: pyo3::Bound<'_, pyo3::PyAny>,
) -> CryptographyResult<ECPrivateKey> {
    let curve = curve_from_py_curve(py, py_curve.clone())?;
    let private_value = utils::py_int_to_bn(py, py_private_value)?;

    let mut point = openssl::ec::EcPoint::new(&curve)?;
    let mut bn_ctx = openssl::bn::BigNumContext::new()?;
    point.mul_generator2(&curve, &private_value, &mut bn_ctx)?;
    let ec = openssl::ec::EcKey::from_private_components(&curve, &private_value, &point)
        .map_err(|_| pyo3::exceptions::PyValueError::new_err("Invalid EC key"))?;
    ec.check_key().map_err(|_| {
        pyo3::exceptions::PyValueError::new_err("Invalid EC key (key out of range, infinity, etc.)")
    })?;
    let pkey = openssl::pkey::PKey::from_ec_key(ec)?;

    Ok(ECPrivateKey {
        pkey,
        curve: py_curve.into(),
    })
}

#[pyo3::pyfunction]
pub(crate) fn from_public_bytes(
    py: pyo3::Python<'_>,
    py_curve: pyo3::Bound<'_, pyo3::PyAny>,
    data: &[u8],
) -> CryptographyResult<ECPublicKey> {
    let curve = curve_from_py_curve(py, py_curve.clone())?;

    let mut bn_ctx = openssl::bn::BigNumContext::new()?;
    let point = openssl::ec::EcPoint::from_bytes(&curve, data, &mut bn_ctx)
        .map_err(|_| pyo3::exceptions::PyValueError::new_err("Invalid EC key."))?;
    let ec = openssl::ec::EcKey::from_public_key(&curve, &point)?;
    let pkey = openssl::pkey::PKey::from_ec_key(ec)?;

    ECPublicKey::new(pkey, py_curve.into())
}

// NO-COVERAGE-START
#[pyo3::pymethods]
// NO-COVERAGE-END
impl ECPrivateKey {
    #[getter]
    fn key_size<'p>(
        &'p self,
        py: pyo3::Python<'p>,
    ) -> pyo3::PyResult<pyo3::Bound<'p, pyo3::PyAny>> {
        self.curve.bind(py).getattr(pyo3::intern!(py, "key_size"))
    }

    fn exchange<'p>(
        &self,
        py: pyo3::Python<'p>,
        algorithm: pyo3::Bound<'_, pyo3::PyAny>,
        peer_public_key: &ECPublicKey,
    ) -> CryptographyResult<pyo3::Bound<'p, pyo3::types::PyBytes>> {
        if !algorithm.is_instance(&types::ECDH.get(py)?)? {
            return Err(CryptographyError::from(
                exceptions::UnsupportedAlgorithm::new_err((
                    "Unsupported EC exchange algorithm",
                    exceptions::Reasons::UNSUPPORTED_EXCHANGE_ALGORITHM,
                )),
            ));
        }

        let mut deriver = openssl::derive::Deriver::new(&self.pkey)?;
        // If `set_peer_ex` is available, we don't validate the key. This is
        // because we already validated it sufficiently when we created the
        // ECPublicKey object.
        #[cfg(not(any(
            CRYPTOGRAPHY_IS_LIBRESSL,
            CRYPTOGRAPHY_IS_BORINGSSL,
            CRYPTOGRAPHY_IS_AWSLC
        )))]
        deriver
            .set_peer_ex(&peer_public_key.pkey, false)
            .map_err(|_| pyo3::exceptions::PyValueError::new_err("Error computing shared key."))?;

        #[cfg(any(
            CRYPTOGRAPHY_IS_LIBRESSL,
            CRYPTOGRAPHY_IS_BORINGSSL,
            CRYPTOGRAPHY_IS_AWSLC
        ))]
        deriver
            .set_peer(&peer_public_key.pkey)
            .map_err(|_| pyo3::exceptions::PyValueError::new_err("Error computing shared key."))?;

        let len = deriver.len()?;
        Ok(pyo3::types::PyBytes::new_with(py, len, |b| {
            // Previously it was possible to have derive return an error
            // if a public key was in a subgroup. Now that we only
            // support cofactor 1 curves this should be unreachable
            // so we unwrap.
            let n = py.detach(|| deriver.derive(b)).unwrap();
            assert_eq!(n, b.len());
            Ok(())
        })?)
    }

    fn sign<'p>(
        &self,
        py: pyo3::Python<'p>,
        data: CffiBuf<'_>,
        signature_algorithm: pyo3::Bound<'_, pyo3::PyAny>,
    ) -> CryptographyResult<pyo3::Bound<'p, pyo3::types::PyBytes>> {
        if !signature_algorithm.is_instance(&types::ECDSA.get(py)?)? {
            return Err(CryptographyError::from(
                exceptions::UnsupportedAlgorithm::new_err((
                    "Unsupported elliptic curve signature algorithm",
                    exceptions::Reasons::UNSUPPORTED_PUBLIC_KEY_ALGORITHM,
                )),
            ));
        }
        let bound_algorithm = signature_algorithm.getattr(pyo3::intern!(py, "algorithm"))?;

        // For SM2 keys (non-Prehashed), use raw EVP_DigestSign with SM2 distid
        // so OpenSSL performs GM/T 0003 Z-value preprocessing internally.
        #[cfg(not(any(
            CRYPTOGRAPHY_IS_LIBRESSL,
            CRYPTOGRAPHY_IS_BORINGSSL,
            CRYPTOGRAPHY_IS_AWSLC
        )))]
        {
            let curve_name = self
                .curve
                .bind(py)
                .getattr(pyo3::intern!(py, "name"))?
                .extract::<pyo3::pybacked::PyBackedStr>()?;
            if &*curve_name == "sm2" && !bound_algorithm.is_instance(&types::PREHASHED.get(py)?)? {
                let deterministic: bool = signature_algorithm
                    .getattr(pyo3::intern!(py, "deterministic_signing"))?
                    .extract()?;
                if deterministic {
                    return Err(CryptographyError::from(
                        exceptions::UnsupportedAlgorithm::new_err((
                            "Deterministic signing is not supported for SM2",
                            exceptions::Reasons::UNSUPPORTED_PUBLIC_KEY_ALGORITHM,
                        )),
                    ));
                }
                let md =
                    crate::backend::hashes::message_digest_from_algorithm(py, &bound_algorithm)?;
                let data_bytes = data.as_bytes();
                let sig = py.detach(|| {
                    // SAFETY: `self.pkey` and `md` are valid OpenSSL objects and
                    // `data_bytes` is a valid slice for the duration of the call.
                    unsafe { sm2_evp_digest_sign(&self.pkey, &md, data_bytes) }
                })?;
                return Ok(pyo3::types::PyBytes::new(py, &sig));
            }
        }

        let (data, algo) =
            utils::calculate_digest_and_algorithm(py, data.as_bytes(), &bound_algorithm)?;

        let mut signer = openssl::pkey_ctx::PkeyCtx::new(&self.pkey)?;
        signer.sign_init()?;
        cfg_if::cfg_if! {
            if #[cfg(CRYPTOGRAPHY_OPENSSL_320_OR_GREATER)]{
                let deterministic: bool = signature_algorithm
                    .getattr(pyo3::intern!(py, "deterministic_signing"))?
                    .extract()?;
                if deterministic {
                    let hash_function_name = algo
                        .getattr(pyo3::intern!(py, "name"))?
                        .extract::<pyo3::pybacked::PyBackedStr>()?;
                    let hash_function = openssl::md::Md::fetch(None, &hash_function_name, None)?;
                    // Setting a deterministic nonce type requires to explicitly set the hash function.
                    // See https://github.com/openssl/openssl/issues/23205
                    signer.set_signature_md(&hash_function)?;
                    signer.set_nonce_type(openssl::pkey_ctx::NonceType::DETERMINISTIC_K)?;
                } else {
                    signer.set_nonce_type(openssl::pkey_ctx::NonceType::RANDOM_K)?;
                }
            } else {
                let _ = algo;
            }
        }

        // TODO: This does an extra allocation and copy. This can't easily use
        // `PyBytes::new_with` because the exact length of the signature isn't
        // easily known a priori (if `r` or `s` has a leading 0, the signature
        // will be a byte or two shorter than the maximum possible length).
        let data_bytes = data.as_bytes();
        let sig = py.detach(|| {
            let mut sig = vec![];
            signer.sign_to_vec(data_bytes, &mut sig)?;
            Ok::<_, openssl::error::ErrorStack>(sig)
        })?;
        Ok(pyo3::types::PyBytes::new(py, &sig))
    }

    #[pyo3(signature = (ciphertext, *, mode="der"))]
    fn decrypt<'p>(
        &self,
        py: pyo3::Python<'p>,
        ciphertext: CffiBuf<'_>,
        mode: &str,
    ) -> CryptographyResult<pyo3::Bound<'p, pyo3::types::PyBytes>> {
        #[cfg(not(any(
            CRYPTOGRAPHY_IS_LIBRESSL,
            CRYPTOGRAPHY_IS_BORINGSSL,
            CRYPTOGRAPHY_IS_AWSLC
        )))]
        {
            let curve_name = self
                .curve
                .bind(py)
                .getattr(pyo3::intern!(py, "name"))?
                .extract::<pyo3::pybacked::PyBackedStr>()?;
            if &*curve_name == "sm2" {
                let sm2_mode = Sm2CipherMode::parse(mode)?;
                let ct_bytes = ciphertext.as_bytes();
                if ct_bytes.is_empty() {
                    return Err(CryptographyError::from(
                        pyo3::exceptions::PyValueError::new_err("Decryption failed."),
                    ));
                }
                let der_ct: Vec<u8> = match sm2_mode {
                    Sm2CipherMode::Der => ct_bytes.to_vec(),
                    Sm2CipherMode::C1C3C2 => {
                        let ec_key = self.pkey.ec_key()?;
                        sm2_raw_to_der(ec_key.group(), ct_bytes, true)?
                    }
                    Sm2CipherMode::C1C2C3 => {
                        let ec_key = self.pkey.ec_key()?;
                        sm2_raw_to_der(ec_key.group(), ct_bytes, false)?
                    }
                };
                let plaintext = py
                    .detach(|| -> Result<Vec<u8>, openssl::error::ErrorStack> {
                        let mut decrypter = openssl::pkey_ctx::PkeyCtx::new(&self.pkey)?;
                        decrypter.decrypt_init()?;
                        let mut out = vec![];
                        decrypter.decrypt_to_vec(&der_ct, &mut out)?;
                        Ok(out)
                    })
                    .map_err(|_| pyo3::exceptions::PyValueError::new_err("Decryption failed."))?;
                return Ok(pyo3::types::PyBytes::new(py, &plaintext));
            }
        }
        let _ = mode;
        Err(CryptographyError::from(
            exceptions::UnsupportedAlgorithm::new_err((
                "Elliptic curve decryption is only supported for SM2",
                exceptions::Reasons::UNSUPPORTED_PUBLIC_KEY_ALGORITHM,
            )),
        ))
    }

    fn public_key(&self, py: pyo3::Python<'_>) -> CryptographyResult<ECPublicKey> {
        let orig_ec = self.pkey.ec_key().unwrap();
        let ec = openssl::ec::EcKey::from_public_key(orig_ec.group(), orig_ec.public_key())?;
        let pkey = openssl::pkey::PKey::from_ec_key(ec)?;

        Ok(ECPublicKey {
            pkey,
            curve: self.curve.clone_ref(py),
        })
    }

    fn private_numbers(
        &self,
        py: pyo3::Python<'_>,
    ) -> CryptographyResult<EllipticCurvePrivateNumbers> {
        let ec = self.pkey.ec_key().unwrap();

        let mut bn_ctx = openssl::bn::BigNumContext::new()?;
        let mut x = openssl::bn::BigNum::new()?;
        let mut y = openssl::bn::BigNum::new()?;
        ec.public_key()
            .affine_coordinates(ec.group(), &mut x, &mut y, &mut bn_ctx)?;
        let py_x = utils::bn_to_py_int(py, &x)?;
        let py_y = utils::bn_to_py_int(py, &y)?;

        let py_private_key = utils::bn_to_py_int(py, ec.private_key())?;

        let public_numbers = EllipticCurvePublicNumbers {
            x: py_x.extract()?,
            y: py_y.extract()?,
            curve: self.curve.clone_ref(py),
        };

        Ok(EllipticCurvePrivateNumbers {
            private_value: py_private_key.extract()?,
            public_numbers: pyo3::Py::new(py, public_numbers)?,
        })
    }

    fn private_bytes<'p>(
        slf: &pyo3::Bound<'p, Self>,
        py: pyo3::Python<'p>,
        encoding: crate::serialization::Encoding,
        format: crate::serialization::PrivateFormat,
        encryption_algorithm: &pyo3::Bound<'p, pyo3::PyAny>,
    ) -> CryptographyResult<pyo3::Bound<'p, pyo3::types::PyBytes>> {
        utils::pkey_private_bytes(
            py,
            slf,
            &slf.borrow().pkey,
            encoding,
            format,
            encryption_algorithm,
            true,
            false,
        )
    }

    fn __copy__(slf: pyo3::PyRef<'_, Self>) -> pyo3::PyRef<'_, Self> {
        slf
    }

    fn __deepcopy__<'p>(
        slf: pyo3::PyRef<'p, Self>,
        _memo: &pyo3::Bound<'p, pyo3::PyAny>,
    ) -> pyo3::PyRef<'p, Self> {
        slf
    }
}

impl ECPublicKey {
    fn new(
        pkey: openssl::pkey::PKey<openssl::pkey::Public>,
        curve: pyo3::Py<pyo3::PyAny>,
    ) -> CryptographyResult<ECPublicKey> {
        let ec = pkey.ec_key()?;
        check_key_infinity(&ec)?;
        let mut bn_ctx = openssl::bn::BigNumContext::new()?;
        let mut cofactor = openssl::bn::BigNum::new()?;
        ec.group().cofactor(&mut cofactor, &mut bn_ctx)?;
        let one = openssl::bn::BigNum::from_u32(1)?;
        // We only support curves with a cofactor of 1.
        // Any change here requires more careful key checking
        assert_eq!(cofactor, one, "cofactor must be 1");
        Ok(ECPublicKey { pkey, curve })
    }
}

#[pyo3::pymethods]
impl ECPublicKey {
    #[getter]
    fn key_size<'p>(
        &'p self,
        py: pyo3::Python<'p>,
    ) -> pyo3::PyResult<pyo3::Bound<'p, pyo3::PyAny>> {
        self.curve.bind(py).getattr(pyo3::intern!(py, "key_size"))
    }

    fn verify(
        &self,
        py: pyo3::Python<'_>,
        signature: CffiBuf<'_>,
        data: CffiBuf<'_>,
        signature_algorithm: pyo3::Bound<'_, pyo3::PyAny>,
    ) -> CryptographyResult<()> {
        if !signature_algorithm.is_instance(&types::ECDSA.get(py)?)? {
            return Err(CryptographyError::from(
                exceptions::UnsupportedAlgorithm::new_err((
                    "Unsupported elliptic curve signature algorithm",
                    exceptions::Reasons::UNSUPPORTED_PUBLIC_KEY_ALGORITHM,
                )),
            ));
        }

        let bound_algorithm = signature_algorithm.getattr(pyo3::intern!(py, "algorithm"))?;

        // For SM2 keys (non-Prehashed), use raw EVP_DigestVerify with SM2 distid
        // so OpenSSL performs GM/T 0003 Z-value preprocessing internally.
        #[cfg(not(any(
            CRYPTOGRAPHY_IS_LIBRESSL,
            CRYPTOGRAPHY_IS_BORINGSSL,
            CRYPTOGRAPHY_IS_AWSLC
        )))]
        {
            let curve_name = self
                .curve
                .bind(py)
                .getattr(pyo3::intern!(py, "name"))?
                .extract::<pyo3::pybacked::PyBackedStr>()?;
            if &*curve_name == "sm2" && !bound_algorithm.is_instance(&types::PREHASHED.get(py)?)? {
                let md =
                    crate::backend::hashes::message_digest_from_algorithm(py, &bound_algorithm)?;
                let sig_bytes = signature.as_bytes();
                let data_bytes = data.as_bytes();
                let valid = py.detach(|| {
                    // SAFETY: `self.pkey` and `md` are valid OpenSSL objects and
                    // `sig_bytes`/`data_bytes` are valid slices for the duration of the call.
                    unsafe { sm2_evp_digest_verify(&self.pkey, &md, sig_bytes, data_bytes) }
                })?;
                if !valid {
                    return Err(CryptographyError::from(
                        exceptions::InvalidSignature::new_err(()),
                    ));
                }
                return Ok(());
            }
        }

        let (data, _) =
            utils::calculate_digest_and_algorithm(py, data.as_bytes(), &bound_algorithm)?;

        let mut verifier = openssl::pkey_ctx::PkeyCtx::new(&self.pkey)?;
        verifier.verify_init()?;
        let data_bytes = data.as_bytes();
        let sig_bytes = signature.as_bytes();
        let valid = py.detach(|| verifier.verify(data_bytes, sig_bytes).unwrap_or(false));
        if !valid {
            return Err(CryptographyError::from(
                exceptions::InvalidSignature::new_err(()),
            ));
        }

        Ok(())
    }

    #[pyo3(signature = (plaintext, *, mode="der"))]
    fn encrypt<'p>(
        &self,
        py: pyo3::Python<'p>,
        plaintext: CffiBuf<'_>,
        mode: &str,
    ) -> CryptographyResult<pyo3::Bound<'p, pyo3::types::PyBytes>> {
        #[cfg(not(any(
            CRYPTOGRAPHY_IS_LIBRESSL,
            CRYPTOGRAPHY_IS_BORINGSSL,
            CRYPTOGRAPHY_IS_AWSLC
        )))]
        {
            let curve_name = self
                .curve
                .bind(py)
                .getattr(pyo3::intern!(py, "name"))?
                .extract::<pyo3::pybacked::PyBackedStr>()?;
            if &*curve_name == "sm2" {
                let sm2_mode = Sm2CipherMode::parse(mode)?;
                let pt_bytes = plaintext.as_bytes();
                if pt_bytes.is_empty() {
                    return Err(CryptographyError::from(
                        pyo3::exceptions::PyValueError::new_err(
                            "Plaintext must not be empty for SM2 encryption",
                        ),
                    ));
                }
                let der_ct = py.detach(|| -> Result<Vec<u8>, openssl::error::ErrorStack> {
                    let mut encrypter = openssl::pkey_ctx::PkeyCtx::new(&self.pkey)?;
                    encrypter.encrypt_init()?;
                    let mut out = vec![];
                    encrypter.encrypt_to_vec(pt_bytes, &mut out)?;
                    Ok(out)
                })?;
                let ciphertext = match sm2_mode {
                    Sm2CipherMode::Der => der_ct,
                    Sm2CipherMode::C1C3C2 => sm2_der_to_raw(&der_ct, true)?,
                    Sm2CipherMode::C1C2C3 => sm2_der_to_raw(&der_ct, false)?,
                };
                return Ok(pyo3::types::PyBytes::new(py, &ciphertext));
            }
        }
        let _ = mode;
        Err(CryptographyError::from(
            exceptions::UnsupportedAlgorithm::new_err((
                "Elliptic curve encryption is only supported for SM2",
                exceptions::Reasons::UNSUPPORTED_PUBLIC_KEY_ALGORITHM,
            )),
        ))
    }

    fn public_numbers(
        &self,
        py: pyo3::Python<'_>,
    ) -> CryptographyResult<EllipticCurvePublicNumbers> {
        let ec = self.pkey.ec_key().unwrap();

        let mut bn_ctx = openssl::bn::BigNumContext::new()?;
        let mut x = openssl::bn::BigNum::new()?;
        let mut y = openssl::bn::BigNum::new()?;
        ec.public_key()
            .affine_coordinates(ec.group(), &mut x, &mut y, &mut bn_ctx)?;
        let py_x = utils::bn_to_py_int(py, &x)?;
        let py_y = utils::bn_to_py_int(py, &y)?;

        Ok(EllipticCurvePublicNumbers {
            x: py_x.extract()?,
            y: py_y.extract()?,
            curve: self.curve.clone_ref(py),
        })
    }

    fn public_bytes<'p>(
        slf: &pyo3::Bound<'p, Self>,
        py: pyo3::Python<'p>,
        encoding: crate::serialization::Encoding,
        format: crate::serialization::PublicFormat,
    ) -> CryptographyResult<pyo3::Bound<'p, pyo3::types::PyBytes>> {
        utils::pkey_public_bytes(py, slf, &slf.borrow().pkey, encoding, format, true, false)
    }

    fn __eq__(&self, other: pyo3::PyRef<'_, Self>) -> bool {
        self.pkey.public_eq(&other.pkey)
    }

    fn __copy__(slf: pyo3::PyRef<'_, Self>) -> pyo3::PyRef<'_, Self> {
        slf
    }

    fn __deepcopy__<'p>(
        slf: pyo3::PyRef<'p, Self>,
        _memo: &pyo3::Bound<'p, pyo3::PyAny>,
    ) -> pyo3::PyRef<'p, Self> {
        slf
    }
}

#[pyo3::pyclass(frozen, module = "cryptography.hazmat.primitives.asymmetric.ec")]
struct EllipticCurvePrivateNumbers {
    #[pyo3(get)]
    private_value: pyo3::Py<pyo3::types::PyInt>,
    #[pyo3(get)]
    public_numbers: pyo3::Py<EllipticCurvePublicNumbers>,
}

#[pyo3::pyclass(frozen, module = "cryptography.hazmat.primitives.asymmetric.ec")]
struct EllipticCurvePublicNumbers {
    #[pyo3(get)]
    x: pyo3::Py<pyo3::types::PyInt>,
    #[pyo3(get)]
    y: pyo3::Py<pyo3::types::PyInt>,
    #[pyo3(get)]
    curve: pyo3::Py<pyo3::PyAny>,
}

fn public_key_from_numbers(
    py: pyo3::Python<'_>,
    numbers: &EllipticCurvePublicNumbers,
    curve: &openssl::ec::EcGroupRef,
) -> CryptographyResult<openssl::ec::EcKey<openssl::pkey::Public>> {
    if numbers.x.bind(py).lt(0)? || numbers.y.bind(py).lt(0)? {
        return Err(CryptographyError::from(
            pyo3::exceptions::PyValueError::new_err(
                "Invalid EC key. Both x and y must be non-negative.",
            ),
        ));
    }

    let x = utils::py_int_to_bn(py, numbers.x.bind(py))?;
    let y = utils::py_int_to_bn(py, numbers.y.bind(py))?;

    let mut point = openssl::ec::EcPoint::new(curve)?;
    let mut bn_ctx = openssl::bn::BigNumContext::new()?;
    point
        .set_affine_coordinates_gfp(curve, &x, &y, &mut bn_ctx)
        .map_err(|_| {
            pyo3::exceptions::PyValueError::new_err(
                "Invalid EC key. Point is not on the curve specified.",
            )
        })?;

    Ok(openssl::ec::EcKey::from_public_key(curve, &point)?)
}

#[pyo3::pymethods]
impl EllipticCurvePrivateNumbers {
    #[new]
    fn new(
        private_value: pyo3::Py<pyo3::types::PyInt>,
        public_numbers: pyo3::Py<EllipticCurvePublicNumbers>,
    ) -> EllipticCurvePrivateNumbers {
        EllipticCurvePrivateNumbers {
            private_value,
            public_numbers,
        }
    }

    #[pyo3(signature = (backend=None))]
    fn private_key(
        &self,
        py: pyo3::Python<'_>,
        backend: Option<pyo3::Bound<'_, pyo3::PyAny>>,
    ) -> CryptographyResult<ECPrivateKey> {
        let _ = backend;

        let curve = curve_from_py_curve(py, self.public_numbers.get().curve.bind(py).clone())?;
        let public_key = public_key_from_numbers(py, self.public_numbers.get(), &curve)?;
        let private_value = utils::py_int_to_bn(py, self.private_value.bind(py))?;

        let mut bn_ctx = openssl::bn::BigNumContext::new()?;
        let mut expected_pub = openssl::ec::EcPoint::new(&curve)?;
        expected_pub.mul_generator2(&curve, &private_value, &mut bn_ctx)?;
        if !expected_pub.eq(&curve, public_key.public_key(), &mut bn_ctx)? {
            return Err(CryptographyError::from(
                pyo3::exceptions::PyValueError::new_err("Invalid EC key."),
            ));
        }

        let private_key = openssl::ec::EcKey::from_private_components(
            &curve,
            &private_value,
            public_key.public_key(),
        )
        .map_err(|_| pyo3::exceptions::PyValueError::new_err("Invalid EC key."))?;
        // The comparison above can't catch a private value outside the
        // group order (e.g. n + d gives the same point as d), so validate
        // the key as `derive_private_key` and the key loaders do.
        private_key
            .check_key()
            .map_err(|_| pyo3::exceptions::PyValueError::new_err("Invalid EC key."))?;

        let pkey = openssl::pkey::PKey::from_ec_key(private_key)?;

        Ok(ECPrivateKey {
            pkey,
            curve: self.public_numbers.get().curve.clone_ref(py),
        })
    }

    fn __eq__(
        &self,
        py: pyo3::Python<'_>,
        other: pyo3::PyRef<'_, Self>,
    ) -> CryptographyResult<bool> {
        Ok(
            (**self.private_value.bind(py)).eq(other.private_value.bind(py))?
                && self
                    .public_numbers
                    .bind(py)
                    .eq(other.public_numbers.bind(py))?,
        )
    }

    fn __hash__(&self, py: pyo3::Python<'_>) -> CryptographyResult<u64> {
        let mut hasher = DefaultHasher::new();
        self.private_value.bind(py).hash()?.hash(&mut hasher);
        self.public_numbers.bind(py).hash()?.hash(&mut hasher);
        Ok(hasher.finish())
    }
}

#[pyo3::pymethods]
impl EllipticCurvePublicNumbers {
    #[new]
    fn new(
        py: pyo3::Python<'_>,
        x: pyo3::Py<pyo3::types::PyInt>,
        y: pyo3::Py<pyo3::types::PyInt>,
        curve: pyo3::Py<pyo3::PyAny>,
    ) -> CryptographyResult<EllipticCurvePublicNumbers> {
        if !curve
            .bind(py)
            .is_instance(&types::ELLIPTIC_CURVE.get(py)?)?
        {
            return Err(CryptographyError::from(
                pyo3::exceptions::PyTypeError::new_err(
                    "curve must provide the EllipticCurve interface.",
                ),
            ));
        }

        Ok(EllipticCurvePublicNumbers { x, y, curve })
    }

    #[pyo3(signature = (backend=None))]
    fn public_key(
        &self,
        py: pyo3::Python<'_>,
        backend: Option<pyo3::Bound<'_, pyo3::PyAny>>,
    ) -> CryptographyResult<ECPublicKey> {
        let _ = backend;

        let curve = curve_from_py_curve(py, self.curve.bind(py).clone())?;
        let public_key = public_key_from_numbers(py, self, &curve)?;

        let pkey = openssl::pkey::PKey::from_ec_key(public_key)?;

        ECPublicKey::new(pkey, self.curve.clone_ref(py))
    }

    fn __eq__(
        &self,
        py: pyo3::Python<'_>,
        other: pyo3::PyRef<'_, Self>,
    ) -> CryptographyResult<bool> {
        Ok((**self.x.bind(py)).eq(other.x.bind(py))?
            && (**self.y.bind(py)).eq(other.y.bind(py))?
            && self
                .curve
                .bind(py)
                .getattr(pyo3::intern!(py, "name"))?
                .eq(other.curve.bind(py).getattr(pyo3::intern!(py, "name"))?)?
            && self
                .curve
                .bind(py)
                .getattr(pyo3::intern!(py, "key_size"))?
                .eq(other
                    .curve
                    .bind(py)
                    .getattr(pyo3::intern!(py, "key_size"))?)?)
    }

    fn __hash__(&self, py: pyo3::Python<'_>) -> CryptographyResult<u64> {
        let mut hasher = DefaultHasher::new();
        self.x.bind(py).hash()?.hash(&mut hasher);
        self.y.bind(py).hash()?.hash(&mut hasher);
        self.curve
            .bind(py)
            .getattr(pyo3::intern!(py, "name"))?
            .hash()?
            .hash(&mut hasher);
        self.curve
            .bind(py)
            .getattr(pyo3::intern!(py, "key_size"))?
            .hash()?
            .hash(&mut hasher);
        Ok(hasher.finish())
    }

    fn __repr__<'py>(
        &self,
        py: pyo3::Python<'py>,
    ) -> pyo3::PyResult<pyo3::Bound<'py, pyo3::types::PyString>> {
        let x = self.x.bind(py);
        let y = self.y.bind(py);
        let curve_name = self.curve.bind(py).getattr(pyo3::intern!(py, "name"))?;
        pyo3::types::PyString::from_fmt(
            py,
            format_args!("<EllipticCurvePublicNumbers(curve={curve_name}, x={x}, y={y})>"),
        )
    }
}

/// Raw EVP_DigestSign for SM2 with distid set per GM/T 0009.
#[cfg(not(any(
    CRYPTOGRAPHY_IS_LIBRESSL,
    CRYPTOGRAPHY_IS_BORINGSSL,
    CRYPTOGRAPHY_IS_AWSLC
)))]
unsafe fn sm2_evp_digest_sign(
    pkey: &openssl::pkey::PKey<openssl::pkey::Private>,
    md: &openssl::hash::MessageDigest,
    data: &[u8],
) -> CryptographyResult<Vec<u8>> {
    let md_ctx = openssl_sys::EVP_MD_CTX_new();
    if md_ctx.is_null() {
        return Err(CryptographyError::from(openssl::error::ErrorStack::get()));
    }
    // RAII guard to free EVP_MD_CTX on all exit paths
    struct MdCtxGuard(*mut openssl_sys::EVP_MD_CTX);
    impl Drop for MdCtxGuard {
        fn drop(&mut self) {
            // SAFETY: `self.0` was allocated by `EVP_MD_CTX_new` and is freed once on drop.
            unsafe {
                openssl_sys::EVP_MD_CTX_free(self.0);
            }
        }
    }
    let _guard = MdCtxGuard(md_ctx);

    let mut pctx: *mut openssl_sys::EVP_PKEY_CTX = std::ptr::null_mut();
    if openssl_sys::EVP_DigestSignInit(
        md_ctx,
        &mut pctx,
        md.as_ptr(),
        std::ptr::null_mut(),
        pkey.as_ptr(),
    ) != 1
    {
        return Err(CryptographyError::from(openssl::error::ErrorStack::get()));
    }

    // Set SM2 user ID (distid) per GM/T 0009
    if EVP_PKEY_CTX_set1_id(
        pctx,
        SM2_DEFAULT_ID.as_ptr() as *const std::ffi::c_void,
        SM2_DEFAULT_ID.len() as std::os::raw::c_int,
    ) != 1
    {
        return Err(CryptographyError::from(openssl::error::ErrorStack::get()));
    }

    // Query maximum signature length
    let mut sig_len: usize = 0;
    if openssl_sys::EVP_DigestSign(
        md_ctx,
        std::ptr::null_mut(),
        &mut sig_len,
        data.as_ptr(),
        data.len(),
    ) != 1
    {
        return Err(CryptographyError::from(openssl::error::ErrorStack::get()));
    }

    // Produce the actual signature
    let mut sig = vec![0u8; sig_len];
    if openssl_sys::EVP_DigestSign(
        md_ctx,
        sig.as_mut_ptr(),
        &mut sig_len,
        data.as_ptr(),
        data.len(),
    ) != 1
    {
        return Err(CryptographyError::from(openssl::error::ErrorStack::get()));
    }
    sig.truncate(sig_len);
    Ok(sig)
}

/// Raw EVP_DigestVerify for SM2 with distid set per GM/T 0009.
#[cfg(not(any(
    CRYPTOGRAPHY_IS_LIBRESSL,
    CRYPTOGRAPHY_IS_BORINGSSL,
    CRYPTOGRAPHY_IS_AWSLC
)))]
unsafe fn sm2_evp_digest_verify(
    pkey: &openssl::pkey::PKey<openssl::pkey::Public>,
    md: &openssl::hash::MessageDigest,
    signature: &[u8],
    data: &[u8],
) -> CryptographyResult<bool> {
    let md_ctx = openssl_sys::EVP_MD_CTX_new();
    if md_ctx.is_null() {
        return Err(CryptographyError::from(openssl::error::ErrorStack::get()));
    }
    struct MdCtxGuard(*mut openssl_sys::EVP_MD_CTX);
    impl Drop for MdCtxGuard {
        fn drop(&mut self) {
            // SAFETY: `self.0` was allocated by `EVP_MD_CTX_new` and is freed once on drop.
            unsafe {
                openssl_sys::EVP_MD_CTX_free(self.0);
            }
        }
    }
    let _guard = MdCtxGuard(md_ctx);

    let mut pctx: *mut openssl_sys::EVP_PKEY_CTX = std::ptr::null_mut();
    if openssl_sys::EVP_DigestVerifyInit(
        md_ctx,
        &mut pctx,
        md.as_ptr(),
        std::ptr::null_mut(),
        pkey.as_ptr(),
    ) != 1
    {
        return Err(CryptographyError::from(openssl::error::ErrorStack::get()));
    }

    // Set SM2 user ID (distid) per GM/T 0009
    if EVP_PKEY_CTX_set1_id(
        pctx,
        SM2_DEFAULT_ID.as_ptr() as *const std::ffi::c_void,
        SM2_DEFAULT_ID.len() as std::os::raw::c_int,
    ) != 1
    {
        return Err(CryptographyError::from(openssl::error::ErrorStack::get()));
    }

    let ret = openssl_sys::EVP_DigestVerify(
        md_ctx,
        signature.as_ptr(),
        signature.len(),
        data.as_ptr(),
        data.len(),
    );
    if ret != 1 {
        // Consume any OpenSSL errors from the failed verification
        // to keep the error stack clean.
        let _ = openssl::error::ErrorStack::get();
    }
    Ok(ret == 1)
}

#[cfg(not(any(
    CRYPTOGRAPHY_IS_LIBRESSL,
    CRYPTOGRAPHY_IS_BORINGSSL,
    CRYPTOGRAPHY_IS_AWSLC
)))]
#[derive(Clone, Copy, PartialEq, Eq)]
enum Sm2CipherMode {
    Der,
    C1C3C2,
    C1C2C3,
}

#[cfg(not(any(
    CRYPTOGRAPHY_IS_LIBRESSL,
    CRYPTOGRAPHY_IS_BORINGSSL,
    CRYPTOGRAPHY_IS_AWSLC
)))]
impl Sm2CipherMode {
    fn parse(mode: &str) -> CryptographyResult<Self> {
        match mode.to_ascii_lowercase().as_str() {
            "der" => Ok(Self::Der),
            "c1c3c2" => Ok(Self::C1C3C2),
            "c1c2c3" => Ok(Self::C1C2C3),
            _ => Err(CryptographyError::from(
                pyo3::exceptions::PyValueError::new_err(
                    "mode must be 'der', 'c1c3c2', or 'c1c2c3'",
                ),
            )),
        }
    }
}

#[cfg(not(any(
    CRYPTOGRAPHY_IS_LIBRESSL,
    CRYPTOGRAPHY_IS_BORINGSSL,
    CRYPTOGRAPHY_IS_AWSLC
)))]
#[derive(asn1::Asn1Read, asn1::Asn1Write)]
struct Sm2Ciphertext<'a> {
    x: asn1::BigUint<'a>,
    y: asn1::BigUint<'a>,
    hash: &'a [u8],
    cipher_text: &'a [u8],
}

#[cfg(not(any(
    CRYPTOGRAPHY_IS_LIBRESSL,
    CRYPTOGRAPHY_IS_BORINGSSL,
    CRYPTOGRAPHY_IS_AWSLC
)))]
fn sm2_coord_to_32_bytes(bu: asn1::BigUint<'_>) -> Result<[u8; 32], CryptographyError> {
    let mut b = bu.as_bytes();
    while b.len() > 32 && b[0] == 0 {
        b = &b[1..];
    }
    if b.len() > 32 {
        return Err(CryptographyError::from(
            pyo3::exceptions::PyValueError::new_err("Invalid SM2 ciphertext coordinate length"),
        ));
    }
    let mut out = [0u8; 32];
    out[32 - b.len()..].copy_from_slice(b);
    Ok(out)
}

#[cfg(not(any(
    CRYPTOGRAPHY_IS_LIBRESSL,
    CRYPTOGRAPHY_IS_BORINGSSL,
    CRYPTOGRAPHY_IS_AWSLC
)))]
fn sm2_coord_to_asn1_bytes(coord: &[u8]) -> Vec<u8> {
    let trimmed = match coord.iter().position(|&b| b != 0) {
        Some(idx) => &coord[idx..],
        None => &[0u8],
    };
    if trimmed[0] & 0x80 != 0 {
        let mut out = Vec::with_capacity(trimmed.len() + 1);
        out.push(0x00);
        out.extend_from_slice(trimmed);
        out
    } else {
        trimmed.to_vec()
    }
}

#[cfg(not(any(
    CRYPTOGRAPHY_IS_LIBRESSL,
    CRYPTOGRAPHY_IS_BORINGSSL,
    CRYPTOGRAPHY_IS_AWSLC
)))]
fn sm2_der_to_raw(der: &[u8], c1c3c2: bool) -> CryptographyResult<Vec<u8>> {
    let parsed: Sm2Ciphertext<'_> = asn1::parse_single(der).map_err(|_| {
        pyo3::exceptions::PyValueError::new_err("Failed to parse SM2 DER ciphertext")
    })?;
    if parsed.hash.len() != 32 {
        return Err(CryptographyError::from(
            pyo3::exceptions::PyValueError::new_err("Invalid SM2 ciphertext C3 hash length"),
        ));
    }
    let x = sm2_coord_to_32_bytes(parsed.x)?;
    let y = sm2_coord_to_32_bytes(parsed.y)?;
    let mut out = Vec::with_capacity(1 + 64 + 32 + parsed.cipher_text.len());
    out.push(0x04);
    out.extend_from_slice(&x);
    out.extend_from_slice(&y);
    if c1c3c2 {
        out.extend_from_slice(parsed.hash);
        out.extend_from_slice(parsed.cipher_text);
    } else {
        out.extend_from_slice(parsed.cipher_text);
        out.extend_from_slice(parsed.hash);
    }
    Ok(out)
}

#[cfg(not(any(
    CRYPTOGRAPHY_IS_LIBRESSL,
    CRYPTOGRAPHY_IS_BORINGSSL,
    CRYPTOGRAPHY_IS_AWSLC
)))]
fn sm2_raw_body_to_der(body: &[u8], c1c3c2: bool) -> Result<Vec<u8>, CryptographyError> {
    if body.len() < 97 {
        return Err(CryptographyError::from(
            pyo3::exceptions::PyValueError::new_err("Decryption failed."),
        ));
    }
    let x_bytes = sm2_coord_to_asn1_bytes(&body[0..32]);
    let y_bytes = sm2_coord_to_asn1_bytes(&body[32..64]);
    let (hash, cipher_text) = if c1c3c2 {
        (&body[64..96], &body[96..])
    } else {
        (&body[body.len() - 32..], &body[64..body.len() - 32])
    };
    let ct = Sm2Ciphertext {
        x: asn1::BigUint::new(&x_bytes).unwrap(),
        y: asn1::BigUint::new(&y_bytes).unwrap(),
        hash,
        cipher_text,
    };
    Ok(asn1::write_single(&ct)?)
}

#[cfg(not(any(
    CRYPTOGRAPHY_IS_LIBRESSL,
    CRYPTOGRAPHY_IS_BORINGSSL,
    CRYPTOGRAPHY_IS_AWSLC
)))]
fn sm2_raw_to_der(
    group: &openssl::ec::EcGroupRef,
    raw: &[u8],
    c1c3c2: bool,
) -> CryptographyResult<Vec<u8>> {
    let mut bn_ctx = openssl::bn::BigNumContext::new()?;
    if raw.first() == Some(&0x04)
        && raw.len() >= 98
        && openssl::ec::EcPoint::from_bytes(group, &raw[..65], &mut bn_ctx).is_ok()
    {
        return sm2_raw_body_to_der(&raw[1..], c1c3c2);
    }
    if raw.len() >= 97 {
        let mut uncompressed = [0u8; 65];
        uncompressed[0] = 0x04;
        uncompressed[1..].copy_from_slice(&raw[..64]);
        if openssl::ec::EcPoint::from_bytes(group, &uncompressed, &mut bn_ctx).is_ok() {
            return sm2_raw_body_to_der(raw, c1c3c2);
        }
    }
    Err(CryptographyError::from(
        pyo3::exceptions::PyValueError::new_err("Decryption failed."),
    ))
}

#[pyo3::pymodule(gil_used = false)]
pub(crate) mod ec {
    #[pymodule_export]
    use super::{
        curve_supported, derive_private_key, from_public_bytes, generate_private_key, ECPrivateKey,
        ECPublicKey, EllipticCurvePrivateNumbers, EllipticCurvePublicNumbers,
    };
}
