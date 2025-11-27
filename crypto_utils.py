import json
import binascii
from typing import Union, Dict
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization
from Crypto.Hash import keccak

def generate_key_pair() -> ec.EllipticCurvePrivateKey:
    """
    Generates a SECP256K1 private key.
    
    SECP256K1 is the elliptic curve used by Bitcoin and Ethereum.
    It is defined over a finite field of prime order.
    
    Returns:
        ec.EllipticCurvePrivateKey: The generated private key object.
    """
    return ec.generate_private_key(ec.SECP256K1())

def get_public_key(private_key: ec.EllipticCurvePrivateKey) -> ec.EllipticCurvePublicKey:
    """
    Derives the public key from the private key.
    
    The public key is a point on the elliptic curve (x, y) derived by multiplying
    the generator point G by the private key scalar d: P = d * G.
    
    Args:
        private_key (ec.EllipticCurvePrivateKey): The private key.
        
    Returns:
        ec.EllipticCurvePublicKey: The corresponding public key.
    """
    return private_key.public_key()

def public_key_to_bytes(public_key: ec.EllipticCurvePublicKey) -> bytes:
    """
    Converts a public key to uncompressed bytes (65 bytes).
    
    Format: 0x04 + x_coordinate (32 bytes) + y_coordinate (32 bytes).
    
    Args:
        public_key (ec.EllipticCurvePublicKey): The public key.
        
    Returns:
        bytes: The 65-byte representation of the public key.
    """
    return public_key.public_bytes(
        encoding=serialization.Encoding.X962,
        format=serialization.PublicFormat.UncompressedPoint
    )

def derive_address(public_key: ec.EllipticCurvePublicKey) -> str:
    """
    Derives the Ethereum address from the public key.
    
    Algorithm:
    1. Get uncompressed public key (65 bytes).
    2. Remove the first byte (0x04 prefix).
    3. Compute Keccak-256 hash of the remaining 64 bytes (x and y coordinates).
    4. Take the last 20 bytes of the hash.
    5. Encode as hex and prepend '0x'.
    
    Args:
        public_key (ec.EllipticCurvePublicKey): The public key.
        
    Returns:
        str: The Ethereum address (e.g., '0x...').
    """
    pub_bytes = public_key_to_bytes(public_key)
    # Remove the first byte (0x04 prefix for uncompressed key)
    valid_pub_bytes = pub_bytes[1:]
    
    k = keccak.new(digest_bits=256)
    k.update(valid_pub_bytes)
    address_bytes = k.digest()[-20:]
    
    return "0x" + binascii.hexlify(address_bytes).decode('utf-8')

def sign_message(private_key: ec.EllipticCurvePrivateKey, message: Union[str, Dict]) -> str:
    """
    Signs a message using ECDSA with SHA256.
    
    Note: In a real Ethereum wallet, we would typically hash the message with Keccak-256
    and add the Ethereum specific prefix ("\x19Ethereum Signed Message:\n" + len(msg))
    before signing. Here we use standard ECDSA/SHA256 for demonstration.
    
    Args:
        private_key (ec.EllipticCurvePrivateKey): The signer's private key.
        message (Union[str, Dict]): The message to sign.
        
    Returns:
        str: The signature in hex format.
    """
    if isinstance(message, dict):
        message_bytes = json.dumps(message, sort_keys=True).encode('utf-8')
    elif isinstance(message, str):
        message_bytes = message.encode('utf-8')
    else:
        message_bytes = message

    signature = private_key.sign(
        message_bytes,
        ec.ECDSA(hashes.SHA256())
    )
    return binascii.hexlify(signature).decode('utf-8')

def verify_signature(public_key: ec.EllipticCurvePublicKey, message: Union[str, Dict], signature_hex: str) -> bool:
    """
    Verifies a signature.
    
    Args:
        public_key (ec.EllipticCurvePublicKey): The signer's public key.
        message (Union[str, Dict]): The original message.
        signature_hex (str): The signature to verify (in hex).
        
    Returns:
        bool: True if the signature is valid, False otherwise.
    """
    try:
        if isinstance(message, dict):
            message_bytes = json.dumps(message, sort_keys=True).encode('utf-8')
        elif isinstance(message, str):
            message_bytes = message.encode('utf-8')
        else:
            message_bytes = message
            
        signature = binascii.unhexlify(signature_hex)
        
        public_key.verify(
            signature,
            message_bytes,
            ec.ECDSA(hashes.SHA256())
        )
        return True
    except Exception as e:
        return False

def private_key_to_hex(private_key: ec.EllipticCurvePrivateKey) -> str:
    """
    Helper to convert private key to hex string.
    
    Args:
        private_key (ec.EllipticCurvePrivateKey): The private key.
        
    Returns:
        str: The private key in hex format.
    """
    return binascii.hexlify(
        private_key.private_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )
    ).decode('utf-8')

def public_key_to_hex(public_key: ec.EllipticCurvePublicKey) -> str:
    """
    Helper to convert public key to hex string.
    
    Args:
        public_key (ec.EllipticCurvePublicKey): The public key.
        
    Returns:
        str: The public key in hex format.
    """
    return binascii.hexlify(public_key_to_bytes(public_key)).decode('utf-8')
