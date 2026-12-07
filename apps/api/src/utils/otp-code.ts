export function generateSixDigitCode(): string {
  const random = new Uint32Array(1);
  do {
    crypto.getRandomValues(random);
  } while (random[0] >= 4_294_000_000);
  return (random[0] % 1_000_000).toString().padStart(6, "0");
}
