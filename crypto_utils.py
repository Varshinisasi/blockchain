import base64
import hashlib
import json

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa


def generate_keys():
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()

    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return private_pem.decode(), public_pem.decode()


def canonical_payload(data: dict) -> bytes:
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode()


def normalize_pem(pem_text: str) -> str:
    if pem_text is None:
        return pem_text
    if isinstance(pem_text, bytes):
        pem_text = pem_text.decode()
    pem_text = pem_text.strip()
    if pem_text.startswith('"') and pem_text.endswith('"'):
        pem_text = pem_text[1:-1]
    return pem_text.replace("\\n", "\n")


def sign_data(private_key_pem: str, data: dict) -> str:
    private_key = serialization.load_pem_private_key(normalize_pem(private_key_pem).encode(), password=None)
    signature = private_key.sign(
        canonical_payload(data),
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256(),
    )
    return base64.b64encode(signature).decode()


def verify_signature(public_key_pem: str, data: dict, signature_b64: str) -> bool:
    try:
        public_key = serialization.load_pem_public_key(normalize_pem(public_key_pem).encode())
        public_key.verify(
            base64.b64decode(signature_b64),
            canonical_payload(data),
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256(),
        )
        return True
    except Exception:
        return False


def generate_certificate_hash(student_name: str, student_id: str, degree: str, year: str, institution_id: str) -> str:
    content = f"{student_name}|{student_id}|{degree}|{year}|{institution_id}"
    return hashlib.sha256(content.encode()).hexdigest()
