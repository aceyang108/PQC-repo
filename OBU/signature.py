from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization

import oqs, struct
import pki

# 生成PQC簽章
def gen_dilithium(message):
    sig_name = pki.pqc_alg()

    if type(message) != bytes:
        message = message.encode()

    with oqs.Signature(sig_name) as signer:
        public_key = signer.generate_keypair()
        secret_key = signer.export_secret_key()
        signature = signer.sign(message)
        return signature, public_key

# 生成ECC簽章
def gen_ecc(message):
    if type(message) != bytes:
        message = message.encode()

    private_key = ec.generate_private_key(ec.SECP256R1())
    public_key = private_key.public_key()

    public_key_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

    signature = private_key.sign(
        message,
        ec.ECDSA(hashes.SHA256())
    )
    return signature, public_key_bytes

def gen_hybrid(sig_ecc, sig_pqc):
    # ECC長度(1B) + PQC長度(2B) + 簽章本體
    header = struct.pack('!BH', len(sig_ecc), len(sig_pqc))
    return header + sig_ecc + sig_pqc

def merge_pub(ecc_pub, pqc_pub):
    header = struct.pack('!BH', len(ecc_pub), len(pqc_pub))
    return header + ecc_pub + pqc_pub