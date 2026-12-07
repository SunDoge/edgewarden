import { matchesAccountCiphertextFormat } from "../../utils/user-decryption";

export function matchesAccountEncryptionKey(
  cipher: {
    encryptedByKeyId?: string | null;
    key?: string | null;
    name: string;
  },
  user: { user_key_id: string | null; private_key: string | null },
): boolean {
  return (
    matchesAccountCiphertextFormat(user, cipher.key ?? cipher.name) &&
    (cipher.encryptedByKeyId == null ||
      user.user_key_id == null ||
      cipher.encryptedByKeyId === user.user_key_id)
  );
}
