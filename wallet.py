import click
import os
import json
import binascii
from cryptography.hazmat.primitives import serialization
from crypto_utils import (
    generate_key_pair,
    get_public_key,
    derive_address,
    sign_message,
    verify_signature,
    private_key_to_hex,
    public_key_to_hex,
    public_key_to_bytes
)
from cryptography.hazmat.primitives.asymmetric import ec

KEY_FILE = "wallet_key.hex"

@click.group()
def cli():
    """Crypto Wallet CLI Tool."""
    pass

@cli.command()
def generate():
    """Generates a new key pair and address."""
    private_key = generate_key_pair()
    public_key = get_public_key(private_key)
    address = derive_address(public_key)
    
    priv_hex = private_key_to_hex(private_key)
    pub_hex = public_key_to_hex(public_key)
    
    # Save private key
    with open(KEY_FILE, "w") as f:
        f.write(priv_hex)
        
    click.echo("Wallet generated successfully!")
    click.echo(f"Private Key (saved to {KEY_FILE}): {priv_hex}")
    click.echo(f"Public Key: {pub_hex}")
    click.echo(f"Address: {address}")

@cli.command()
@click.argument('message')
def sign(message):
    """Signs a message using the saved private key."""
    if not os.path.exists(KEY_FILE):
        click.echo("Error: No wallet found. Run 'generate' first.")
        return

    try:
        with open(KEY_FILE, "r") as f:
            priv_hex = f.read().strip()
            
        # Load private key from hex
        # Note: cryptography doesn't have a direct "load_from_hex" for private keys easily exposed
        # We need to reconstruct it.
        # Actually, my helper `private_key_to_hex` used PKCS8 DER.
        # So I should load it back from DER hex.
        
        priv_bytes = binascii.unhexlify(priv_hex)
        private_key = serialization.load_der_private_key(
            priv_bytes,
            password=None
        )
        
        signature = sign_message(private_key, message)
        click.echo(f"Message: {message}")
        click.echo(f"Signature: {signature}")
        
    except Exception as e:
        click.echo(f"Error signing message: {e}")

@cli.command()
@click.argument('message')
@click.argument('signature')
@click.option('--public-key', help='Public key in hex format. If not provided, tries to derive from saved wallet.')
def verify(message, signature, public_key):
    """Verifies a signature."""
    pub_key_obj = None
    
    if public_key:
        try:
            # Reconstruct public key from hex (X962 uncompressed)
            pub_bytes = binascii.unhexlify(public_key)
            pub_key_obj = ec.EllipticCurvePublicKey.from_encoded_point(
                ec.SECP256K1(),
                pub_bytes
            )
        except Exception as e:
            click.echo(f"Error parsing public key: {e}")
            return
    else:
        # Try to load from saved wallet
        if os.path.exists(KEY_FILE):
            try:
                with open(KEY_FILE, "r") as f:
                    priv_hex = f.read().strip()
                priv_bytes = binascii.unhexlify(priv_hex)
                private_key = serialization.load_der_private_key(priv_bytes, password=None)
                pub_key_obj = get_public_key(private_key)
                click.echo("Using public key from saved wallet.")
            except Exception:
                pass
    
    if not pub_key_obj:
        click.echo("Error: Public key not provided and no saved wallet found.")
        return

    is_valid = verify_signature(pub_key_obj, message, signature)
    
    if is_valid:
        click.echo("Signature is VALID.")
    else:
        click.echo("Signature is INVALID.")

if __name__ == '__main__':
    cli()
