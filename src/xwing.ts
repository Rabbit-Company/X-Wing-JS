/**
 * X-Wing hybrid post-quantum key encapsulation, compiled to WebAssembly from the RustCrypto `x-wing` crate.
 *
 * X-Wing combines X25519 with ML-KEM-768 (FIPS 203). The shared secret stays safe as long as either one holds, so it
 * protects against attackers who record traffic today and break X25519 with a quantum computer later. Secret keys and
 * randomness are wiped from WebAssembly memory after every call.
 *
 * A changed ciphertext does not make decapsulation fail: like ML-KEM, X-Wing returns an unrelated secret instead. Use
 * the shared secret as the key of an authenticated cipher, such as XChaCha20-Poly1305, so tampering is detected there.
 *
 * @example
 * ```ts
 * import XWing from "@rabbit-company/x-wing";
 *
 * const recipient = await XWing.generateKeyPair();
 * const { ciphertext, sharedSecret } = await XWing.encapsulate(recipient.publicKey);
 * const received = await XWing.decapsulate(ciphertext, recipient.secretKey); // equals sharedSecret
 * ```
 *
 * @module
 */
import init, { xwing_decapsulate, xwing_encapsulate, xwing_public_key } from "./xwing_wasm.js";
import wasm from "./xwing_wasm_base64.ts";

/** X-Wing key generation, encapsulation and decapsulation. */
export namespace XWing {
	/** Secret key length in bytes. */
	export const SECRET_KEY_LENGTH = 32;
	/** Public key length in bytes. */
	export const PUBLIC_KEY_LENGTH = 1216;
	/** Ciphertext length in bytes. */
	export const CIPHERTEXT_LENGTH = 1120;
	/** Shared secret length in bytes. */
	export const SHARED_SECRET_LENGTH = 32;

	/** A secret key and the public key that belongs to it. */
	export interface KeyPair {
		/** The 1216 byte public key to share. */
		publicKey: Uint8Array;
		/** The 32 byte secret key to keep private. */
		secretKey: Uint8Array;
	}

	/** The result of {@link encapsulate}. */
	export interface Encapsulation {
		/** The 1120 byte ciphertext to send to the owner of the public key. */
		ciphertext: Uint8Array;
		/** The 32 byte shared secret, the same one the recipient gets from {@link decapsulate}. */
		sharedSecret: Uint8Array;
	}

	const RANDOMNESS_LENGTH = 64;
	let loading: Promise<unknown> | null = null;

	function load(): Promise<unknown> {
		loading ??= init({ module_or_path: fromBase64(wasm) }).catch((error) => {
			loading = null;
			throw error;
		});
		return loading;
	}

	function failure(error: unknown): Error {
		return new Error(typeof error === "string" ? error : "key encapsulation failed");
	}

	/**
	 * Creates a random secret key with the platform's cryptographic random generator, and its public key.
	 *
	 * @returns {Promise<KeyPair>} The new key pair.
	 *
	 * @example
	 * ```ts
	 * const { publicKey, secretKey } = await XWing.generateKeyPair();
	 * ```
	 */
	export async function generateKeyPair(): Promise<KeyPair> {
		const secretKey = crypto.getRandomValues(new Uint8Array(SECRET_KEY_LENGTH));
		return { publicKey: await publicKey(secretKey), secretKey };
	}

	/**
	 * Computes the public key of a secret key.
	 *
	 * @param {Uint8Array} secretKey - A 32 byte secret key.
	 * @returns {Promise<Uint8Array>} The 1216 byte public key. Rejects with `secret key must be 32 bytes` for other lengths.
	 *
	 * @example
	 * ```ts
	 * const { secretKey } = await XWing.generateKeyPair();
	 * const publicKey = await XWing.publicKey(secretKey);
	 * ```
	 */
	export async function publicKey(secretKey: Uint8Array): Promise<Uint8Array> {
		await load();
		try {
			return xwing_public_key(secretKey);
		} catch (error) {
			throw failure(error);
		}
	}

	/**
	 * Creates a new shared secret for the owner of a public key, with fresh randomness for every call.
	 *
	 * @param {Uint8Array} publicKey - The recipient's 1216 byte public key.
	 * @returns {Promise<Encapsulation>} The ciphertext to send and the shared secret to use. Rejects with `public key must be 1216 bytes` or `public key is invalid`.
	 *
	 * @example
	 * ```ts
	 * const recipient = await XWing.generateKeyPair();
	 * const { ciphertext, sharedSecret } = await XWing.encapsulate(recipient.publicKey);
	 * ```
	 */
	export async function encapsulate(publicKey: Uint8Array): Promise<Encapsulation> {
		await load();
		const randomness = crypto.getRandomValues(new Uint8Array(RANDOMNESS_LENGTH));
		try {
			const result = xwing_encapsulate(publicKey, randomness);
			return { ciphertext: result.slice(0, CIPHERTEXT_LENGTH), sharedSecret: result.slice(CIPHERTEXT_LENGTH) };
		} catch (error) {
			throw failure(error);
		} finally {
			randomness.fill(0);
		}
	}

	/**
	 * Recovers the shared secret from a ciphertext. A changed ciphertext gives an unrelated secret rather than an error,
	 * so use the secret with an authenticated cipher to detect tampering.
	 *
	 * @param {Uint8Array} ciphertext - The 1120 byte ciphertext from {@link encapsulate}.
	 * @param {Uint8Array} secretKey - The recipient's 32 byte secret key.
	 * @returns {Promise<Uint8Array>} The 32 byte shared secret. Rejects with `ciphertext must be 1120 bytes`, `secret key must be 32 bytes` or `decapsulation failed`.
	 *
	 * @example
	 * ```ts
	 * const recipient = await XWing.generateKeyPair();
	 * const { ciphertext } = await XWing.encapsulate(recipient.publicKey);
	 * const sharedSecret = await XWing.decapsulate(ciphertext, recipient.secretKey);
	 * ```
	 */
	export async function decapsulate(ciphertext: Uint8Array, secretKey: Uint8Array): Promise<Uint8Array> {
		await load();
		try {
			return xwing_decapsulate(secretKey, ciphertext);
		} catch (error) {
			throw failure(error);
		}
	}

	function fromBase64(text: string): Uint8Array {
		return Uint8Array.from(atob(text), (character) => character.charCodeAt(0));
	}
}

export default XWing;
