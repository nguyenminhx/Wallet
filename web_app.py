from flask import Flask, render_template, request, jsonify
from crypto_utils import (
    generate_key_pair,
    get_public_key,
    derive_address,
    sign_message,
    verify_signature,
    private_key_to_hex,
    public_key_to_hex
)
import binascii
import time
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

app = Flask(__name__)

@app.route('/')
def index():
    """Renders the main page."""
    return render_template('index.html')

@app.route('/api/generate', methods=['POST'])
def generate_wallet():
    """
    Generates a new wallet (private key, public key, address).
    
    Returns:
        JSON response with wallet details or error message.
    """
    try:
        private_key = generate_key_pair()
        public_key = get_public_key(private_key)
        address = derive_address(public_key)
        
        priv_hex = private_key_to_hex(private_key)
        pub_hex = public_key_to_hex(public_key)
        
        return jsonify({
            'status': 'success',
            'private_key': priv_hex,
            'public_key': pub_hex,
            'address': address
        })
    except Exception as e:
        return jsonify({'status': 'error', 'message': str(e)}), 500

@app.route('/api/sign', methods=['POST'])
def sign():
    """
    Signs a message with a private key.
    
    Expected JSON payload:
    {
        "private_key": "hex_string",
        "message": "string"
    }
    """
    data = request.json
    private_key_hex = data.get('private_key')
    message = data.get('message')
    
    if not private_key_hex or not message:
        return jsonify({'status': 'error', 'message': 'Missing private_key or message'}), 400
    
    try:
        priv_bytes = binascii.unhexlify(private_key_hex)
        private_key = serialization.load_der_private_key(priv_bytes, password=None)
        signature = sign_message(private_key, message)
        return jsonify({'status': 'success', 'signature': signature})
    except Exception as e:
        return jsonify({'status': 'error', 'message': str(e)}), 500

@app.route('/api/verify', methods=['POST'])
def verify():
    """
    Verifies a signature.
    
    Expected JSON payload:
    {
        "public_key": "hex_string",
        "message": "string",
        "signature": "hex_string"
    }
    """
    data = request.json
    public_key_hex = data.get('public_key')
    message = data.get('message')
    signature = data.get('signature')
    
    if not public_key_hex or not message or not signature:
        return jsonify({'status': 'error', 'message': 'Missing public_key, message, or signature'}), 400
        
    try:
        pub_bytes = binascii.unhexlify(public_key_hex)
        # We need to handle the uncompressed point format properly
        # The crypto_utils.public_key_to_hex returns uncompressed bytes hex
        pub_key_obj = ec.EllipticCurvePublicKey.from_encoded_point(
            ec.SECP256K1(),
            pub_bytes
        )
        
        is_valid = verify_signature(pub_key_obj, message, signature)
        return jsonify({'status': 'success', 'valid': is_valid})
    except Exception as e:
        return jsonify({'status': 'error', 'message': str(e)}), 500

@app.route('/api/history', methods=['GET'])
def get_history():
    """
    Returns mock transaction history for demonstration purposes.
    This adds to the "completeness" of the demo application.
    """
    # Mock data to simulate a real blockchain interaction
    mock_history = [
        {
            'hash': '0x' + binascii.hexlify(b'tx1').decode('utf-8') + '...',
            'from': '0x71C7656EC7ab88b098defB751B7401B5f6d8976F',
            'to': '0x89205A3A3b2A69De6Dbf7f01ED13B2108B2c43e7',
            'value': '0.5 ETH',
            'timestamp': int(time.time()) - 3600
        },
        {
            'hash': '0x' + binascii.hexlify(b'tx2').decode('utf-8') + '...',
            'from': '0x89205A3A3b2A69De6Dbf7f01ED13B2108B2c43e7',
            'to': '0x71C7656EC7ab88b098defB751B7401B5f6d8976F',
            'value': '1.2 ETH',
            'timestamp': int(time.time()) - 86400
        }
    ]
    return jsonify({'status': 'success', 'history': mock_history})

if __name__ == '__main__':
    app.run(debug=True, port=5000)
