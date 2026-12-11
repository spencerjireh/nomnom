import { ikFingerprint } from "../crypto/fingerprint";

/** A device's key fingerprint (from its Ed25519 public key), for telling two
 * devices with the same name apart. */
export function Fingerprint({ hex }: { hex: string }) {
  return <span className="fingerprint">{ikFingerprint(hex)}</span>;
}
