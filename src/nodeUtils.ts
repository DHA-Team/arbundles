export { stringToBuffer, concatBuffers } from "arweave/node/lib/utils";
export { deepHash } from "./deepHash";
import { default as nodeDriver } from "arweave/node/lib/crypto/node-driver";
import type { SignatureOptions } from "arweave/node/lib/crypto/crypto-interface";
import { createPublicKey } from "crypto";
import type { JWKInterface } from "./interface-jwk";

export type { CreateTransactionInterface } from "arweave/node/common";
export { default as Transaction } from "arweave/node/lib/transaction";
export { default as Arweave } from "arweave/node";

const driver: typeof nodeDriver = nodeDriver["default"] ? nodeDriver["default"] : nodeDriver;

export class CryptoDriver extends driver {
  public getPublicKey(jwk: JWKInterface): string {
    return createPublicKey({
      key: { ...jwk },
      format: "jwk",
    })
      .export({
        format: "pem",
        type: "pkcs1",
      })
      .toString();
  }

  // arweave 3 returns plain Uint8Arrays; keep returning Buffers like arweave 1's node driver
  public async sign(jwk: JWKInterface, data: Uint8Array, options?: SignatureOptions): Promise<Uint8Array> {
    return Buffer.from(await super.sign(jwk, data, options));
  }

  public async hash(data: Uint8Array, algorithm?: string): Promise<Uint8Array> {
    return Buffer.from(await super.hash(data, algorithm));
  }

  public async encrypt(data: Uint8Array, key: string | Uint8Array, salt?: string): Promise<Uint8Array> {
    return Buffer.from(await super.encrypt(data, key, salt));
  }

  public async decrypt(encrypted: Uint8Array, key: string | Uint8Array, salt?: string): Promise<Uint8Array> {
    return Buffer.from(await super.decrypt(encrypted, key, salt));
  }
}

let driverInstance: CryptoDriver;
export function getCryptoDriver(): CryptoDriver {
  return (driverInstance ??= new CryptoDriver());
}
