import argparse
import base64
import json
import os
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


KEYS_DIR = Path(__file__).resolve().parent.parent / "keys"


def encrypt_secret(secret: str, public_key_path: Path | None = None) -> dict:
    key_path = public_key_path or KEYS_DIR / "public_key.pem"
    public_key = serialization.load_pem_public_key(key_path.read_bytes())
    data_key = AESGCM.generate_key(bit_length=256)

    nonce = os.urandom(12)
    ciphertext = AESGCM(data_key).encrypt(nonce, secret.encode("utf-8"), None)
    encrypted_data_key = public_key.encrypt(
        data_key,
        padding.OAEP(
            mgf=padding.MGF1(hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )

    return {
        "encrypted_data_key": base64.b64encode(encrypted_data_key).decode("ascii"),
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Encrypt a secret with the public key")
    parser.add_argument("secret")
    parser.add_argument("--public-key", type=Path)
    args = parser.parse_args()
    print(json.dumps(encrypt_secret(args.secret, args.public_key)))


if __name__ == "__main__":
    main()
