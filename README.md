# Envelope-Encryption-Secrets-Manager
A client-side secrets manager using envelope encryption: an AES-GCM data key encrypts each secret payload, and an RSA-OAEP public key encrypts the data key so secrets can be stored safely at rest.
