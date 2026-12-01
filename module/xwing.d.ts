/** X-Wing key generation, encapsulation and decapsulation. */
export declare namespace XWing {
	/** Secret key length in bytes. */
	const SECRET_KEY_LENGTH = 32;
	/** Public key length in bytes. */
	const PUBLIC_KEY_LENGTH = 1216;
	/** Ciphertext length in bytes. */
	const CIPHERTEXT_LENGTH = 1120;
	/** Shared secret length in bytes. */
	const SHARED_SECRET_LENGTH = 32;
	/** A secret key and the public key that belongs to it. */
	interface KeyPair {
		/** The 1216 byte public key to share. */
		publicKey: Uint8Array;
		/** The 32 byte secret key to keep private. */
		secretKey: Uint8Array;
	}
	/** The result of {@link encapsulate}. */
	interface Encapsulation {
		/** The 1120 byte ciphertext to send to the owner of the public key. */
		ciphertext: Uint8Array;
		/** The 32 byte shared secret, the same one the recipient gets from {@link decapsulate}. */
		sharedSecret: Uint8Array;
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
	function generateKeyPair(): Promise<KeyPair>;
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
	function publicKey(secretKey: Uint8Array): Promise<Uint8Array>;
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
	function encapsulate(publicKey: Uint8Array): Promise<Encapsulation>;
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
	function decapsulate(ciphertext: Uint8Array, secretKey: Uint8Array): Promise<Uint8Array>;
}

export {
	XWing as default,
};

export {};
