use ml_kem::array::Array;
use wasm_bindgen::prelude::*;
use x_wing::{Ciphertext, DecapsulationKey, DecapsulationKeyRejectNonContrib, Decapsulator, EncapsulationKey, KeyExport, TryDecapsulate};
use zeroize::Zeroize;

pub const SECRET_KEY_LENGTH: usize = 32;
pub const PUBLIC_KEY_LENGTH: usize = 1216;
pub const CIPHERTEXT_LENGTH: usize = 1120;
pub const SHARED_SECRET_LENGTH: usize = 32;
pub const RANDOMNESS_LENGTH: usize = 64;

fn seed(secret: &[u8]) -> Result<[u8; SECRET_KEY_LENGTH], String> {
	secret.try_into().map_err(|_| format!("secret key must be {SECRET_KEY_LENGTH} bytes"))
}

pub fn public_key(secret: &[u8]) -> Result<Vec<u8>, String> {
	let key = DecapsulationKey::from(seed(secret)?);
	Ok(key.encapsulation_key().to_bytes().to_vec())
}

pub fn encapsulate(public: &[u8], randomness: &[u8]) -> Result<(Vec<u8>, Vec<u8>), String> {
	if public.len() != PUBLIC_KEY_LENGTH {
		return Err(format!("public key must be {PUBLIC_KEY_LENGTH} bytes"));
	}
	let key = EncapsulationKey::try_from(public).map_err(|_| "public key is invalid".to_string())?;
	let randomness = Array::try_from(randomness).map_err(|_| format!("randomness must be {RANDOMNESS_LENGTH} bytes"))?;

	let (ciphertext, shared) = key.encapsulate_deterministic(&randomness);
	Ok((ciphertext.to_vec(), shared.to_vec()))
}

pub fn decapsulate(secret: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, String> {
	let key = DecapsulationKeyRejectNonContrib::from(seed(secret)?);
	let ciphertext: Ciphertext = Array::try_from(ciphertext).map_err(|_| format!("ciphertext must be {CIPHERTEXT_LENGTH} bytes"))?;

	key.try_decapsulate(&ciphertext).map(|shared| shared.to_vec()).map_err(|_| "decapsulation failed".to_string())
}

fn wiped<T>(result: Result<T, String>, secrets: &mut [&mut Vec<u8>]) -> Result<T, JsValue> {
	for secret in secrets.iter_mut() {
		secret.zeroize();
	}
	result.map_err(|error| JsValue::from_str(&error))
}

#[wasm_bindgen]
pub fn xwing_public_key(mut secret: Vec<u8>) -> Result<Vec<u8>, JsValue> {
	let result = public_key(&secret);
	wiped(result, &mut [&mut secret])
}

#[wasm_bindgen]
pub fn xwing_encapsulate(public: Vec<u8>, mut randomness: Vec<u8>) -> Result<Vec<u8>, JsValue> {
	let result = encapsulate(&public, &randomness).map(|(ciphertext, shared)| [ciphertext, shared].concat());
	wiped(result, &mut [&mut randomness])
}

#[wasm_bindgen]
pub fn xwing_decapsulate(mut secret: Vec<u8>, ciphertext: Vec<u8>) -> Result<Vec<u8>, JsValue> {
	let result = decapsulate(&secret, &ciphertext);
	wiped(result, &mut [&mut secret])
}

#[cfg(test)]
mod tests {
	use super::*;
	use serde::Deserialize;

	#[derive(Deserialize)]
	struct Vector {
		seed: String,
		eseed: String,
		ss: String,
		sk: String,
		pk: String,
		ct: String,
	}

	fn vectors() -> Vec<Vector> {
		serde_json::from_str(include_str!("../tests/test-vectors.json")).unwrap()
	}

	fn bytes(value: &str) -> Vec<u8> {
		hex::decode(value).unwrap()
	}

	#[test]
	fn matches_the_draft_test_vectors() {
		for vector in vectors() {
			assert_eq!(bytes(&vector.sk), bytes(&vector.seed));
			assert_eq!(public_key(&bytes(&vector.sk)).unwrap(), bytes(&vector.pk));

			let (ciphertext, shared) = encapsulate(&bytes(&vector.pk), &bytes(&vector.eseed)).unwrap();
			assert_eq!(ciphertext, bytes(&vector.ct));
			assert_eq!(shared, bytes(&vector.ss));
			assert_eq!(decapsulate(&bytes(&vector.sk), &ciphertext).unwrap(), bytes(&vector.ss));
		}
	}

	#[test]
	fn a_changed_ciphertext_gives_another_secret() {
		let vector = &vectors()[0];
		let ciphertext = bytes(&vector.ct);

		for index in [0, 500, 1087, 1088, 1119] {
			let mut changed = ciphertext.clone();
			changed[index] ^= 1;
			assert_ne!(decapsulate(&bytes(&vector.sk), &changed).unwrap_or_default(), bytes(&vector.ss));
		}
	}

	#[test]
	fn refuses_a_zero_x25519_share() {
		let vector = &vectors()[0];
		let mut ciphertext = bytes(&vector.ct);
		ciphertext[1088..].fill(0);

		assert_eq!(decapsulate(&bytes(&vector.sk), &ciphertext), Err("decapsulation failed".to_string()));
	}

	#[test]
	fn refuses_wrong_lengths_and_invalid_keys() {
		let vector = &vectors()[0];

		assert_eq!(public_key(&[0; 31]), Err("secret key must be 32 bytes".to_string()));
		assert_eq!(encapsulate(&[0; 1215], &[0; 64]), Err("public key must be 1216 bytes".to_string()));
		assert_eq!(encapsulate(&bytes(&vector.pk), &[0; 63]), Err("randomness must be 64 bytes".to_string()));
		assert_eq!(encapsulate(&[0xff; 1216], &[0; 64]), Err("public key is invalid".to_string()));
		assert_eq!(decapsulate(&bytes(&vector.sk), &[0; 1119]), Err("ciphertext must be 1120 bytes".to_string()));
	}
}
