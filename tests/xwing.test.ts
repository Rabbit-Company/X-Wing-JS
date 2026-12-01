import { describe, expect, spyOn, test } from "bun:test";

import XWing from "../src/xwing.ts";
import vectors from "./test-vectors.json";

const hex = (value: string) => Uint8Array.from(value.match(/../g) ?? [], (byte) => parseInt(byte, 16));
const toHex = (bytes: Uint8Array) => [...bytes].map((byte) => byte.toString(16).padStart(2, "0")).join("");

describe("X-Wing", () => {
	test.each(vectors)("matches the draft test vector $ss", async (vector) => {
		expect(toHex(await XWing.publicKey(hex(vector.sk)))).toBe(vector.pk);

		const randomness = spyOn(crypto, "getRandomValues").mockImplementationOnce(((array: Uint8Array) => {
			array.set(hex(vector.eseed));
			return array;
		}) as typeof crypto.getRandomValues);
		try {
			const { ciphertext, sharedSecret } = await XWing.encapsulate(hex(vector.pk));
			expect(toHex(ciphertext)).toBe(vector.ct);
			expect(toHex(sharedSecret)).toBe(vector.ss);
		} finally {
			randomness.mockRestore();
		}

		expect(toHex(await XWing.decapsulate(hex(vector.ct), hex(vector.sk)))).toBe(vector.ss);
	});

	test("gives both sides the same secret and never repeats", async () => {
		const recipient = await XWing.generateKeyPair();
		expect(recipient.secretKey).toHaveLength(32);
		expect(recipient.publicKey).toHaveLength(1216);

		const first = await XWing.encapsulate(recipient.publicKey);
		const second = await XWing.encapsulate(recipient.publicKey);
		expect(first.ciphertext).toHaveLength(1120);
		expect(first.sharedSecret).toHaveLength(32);
		expect(toHex(first.sharedSecret)).not.toBe(toHex(second.sharedSecret));
		expect(toHex(first.ciphertext)).not.toBe(toHex(second.ciphertext));

		expect(await XWing.decapsulate(first.ciphertext, recipient.secretKey)).toEqual(first.sharedSecret);
		expect(await XWing.decapsulate(second.ciphertext, recipient.secretKey)).toEqual(second.sharedSecret);
	});

	test("another secret key or a changed ciphertext gives an unrelated secret", async () => {
		const recipient = await XWing.generateKeyPair();
		const other = await XWing.generateKeyPair();
		const { ciphertext, sharedSecret } = await XWing.encapsulate(recipient.publicKey);

		expect(await XWing.decapsulate(ciphertext, other.secretKey)).not.toEqual(sharedSecret);
		for (const index of [0, 600, 1087, 1088, 1119]) {
			const changed = ciphertext.slice();
			changed[index]! ^= 1;
			expect(await XWing.decapsulate(changed, recipient.secretKey).catch(() => null)).not.toEqual(sharedSecret);
		}
	});

	test("refuses an all-zero X25519 share", async () => {
		const recipient = await XWing.generateKeyPair();
		const { ciphertext } = await XWing.encapsulate(recipient.publicKey);
		ciphertext.fill(0, 1088);

		await expect(XWing.decapsulate(ciphertext, recipient.secretKey)).rejects.toThrow("decapsulation failed");
	});

	test("refuses wrong lengths and invalid public keys", async () => {
		const recipient = await XWing.generateKeyPair();
		const { ciphertext } = await XWing.encapsulate(recipient.publicKey);

		await expect(XWing.publicKey(new Uint8Array(31))).rejects.toThrow("secret key must be 32 bytes");
		await expect(XWing.encapsulate(new Uint8Array(1215))).rejects.toThrow("public key must be 1216 bytes");
		await expect(XWing.encapsulate(new Uint8Array(1216).fill(0xff))).rejects.toThrow("public key is invalid");
		await expect(XWing.decapsulate(ciphertext.slice(0, 1119), recipient.secretKey)).rejects.toThrow("ciphertext must be 1120 bytes");
		await expect(XWing.decapsulate(ciphertext, new Uint8Array(33))).rejects.toThrow("secret key must be 32 bytes");
	});

	test("leaves the caller's secret key unchanged", async () => {
		const recipient = await XWing.generateKeyPair();
		const copy = recipient.secretKey.slice();
		const { ciphertext } = await XWing.encapsulate(recipient.publicKey);
		await XWing.decapsulate(ciphertext, recipient.secretKey);

		expect(recipient.secretKey).toEqual(copy);
	});
});
