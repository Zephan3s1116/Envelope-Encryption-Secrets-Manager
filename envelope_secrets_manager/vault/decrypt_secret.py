import argparse
import base64
import json
from pathlib import Path
from typing import Mapping

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


KEYS_DIR = Path(__file__).resolve().parent.parent / "keys"


def decrypt_secret(envelope: Mapping[str, str], private_key_path: Path | None = None) -> str:
    key_path = private_key_path or KEYS_DIR / "private_key.pem"
    private_key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)

    encrypted_data_key = base64.b64decode(envelope["encrypted_data_key"])
    nonce = base64.b64decode(envelope["nonce"])
    ciphertext = base64.b64decode(envelope["ciphertext"])

    data_key = private_key.decrypt(
        encrypted_data_key,
        padding.OAEP(
            mgf=padding.MGF1(hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    return AESGCM(data_key).decrypt(nonce, ciphertext, None).decode("utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description="Decrypt an encrypted secret")
    parser.add_argument("envelope", help="Encrypted secret JSON")
    parser.add_argument("--private-key", type=Path)
    args = parser.parse_args()
    envelope = json.loads(args.envelope)
    print(decrypt_secret(envelope, args.private_key))


if __name__ == "__main__":
    main()
