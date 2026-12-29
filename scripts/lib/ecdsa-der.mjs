// WebAuthn §6.5.5 signs ES256 as DER Ecdsa-Sig-Value, but Web Crypto takes only fixed-width r || s.
export function ecdsaDerToRaw(der) {
  const raw = new Uint8Array(64);
  if (der[0] !== 0x30 || der[1] !== der.length - 2 || der.length > 72) return undefined;
  let at = 2;
  for (const end of [32, 64]) {
    const length = der[at + 1];
    const integer = der.subarray(at + 2, at + 2 + length);
    if (der[at] !== 0x02 || !(length > 0) || integer.length !== length || integer[0] & 0x80) return undefined;
    const padded = integer[0] === 0 && length > 1;
    if (padded && !(integer[1] & 0x80)) return undefined;
    const magnitude = padded ? integer.subarray(1) : integer;
    if (magnitude.length > 32) return undefined;
    raw.set(magnitude, end - magnitude.length);
    at += 2 + length;
  }
  return at === der.length ? raw : undefined;
}
