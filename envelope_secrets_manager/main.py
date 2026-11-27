import argparse
import json

try:
    from .vault.decrypt_secret import decrypt_secret
    from .vault.encrypt_secret import encrypt_secret
except ImportError:
    from vault.decrypt_secret import decrypt_secret
    from vault.encrypt_secret import encrypt_secret


def main() -> None:
    parser = argparse.ArgumentParser(description="Envelope encryption secrets manager")
    subparsers = parser.add_subparsers(dest="command", required=True)

    encrypt_parser = subparsers.add_parser("encrypt")
    encrypt_parser.add_argument("secret")

    decrypt_parser = subparsers.add_parser("decrypt")
    decrypt_parser.add_argument("envelope")

    args = parser.parse_args()
    if args.command == "encrypt":
        print(json.dumps(encrypt_secret(args.secret)))
    else:
        envelope = json.loads(args.envelope)
        print(decrypt_secret(envelope))


if __name__ == "__main__":
    main()
