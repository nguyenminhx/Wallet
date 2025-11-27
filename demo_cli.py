import subprocess
import re
import sys

def run_command(command):
    """Runs a shell command and returns the output."""
    result = subprocess.run(command, shell=True, capture_output=True, text=True)
    if result.returncode != 0:
        print(f"Error running command: {command}")
        print(result.stderr)
        sys.exit(1)
    return result.stdout.strip()

def main():
    print("Running Crypto Wallet CLI Demo...")

    # 1. Generate Wallet
    print("\n[1] Generating Wallet...")
    output = run_command("python wallet.py generate")
    print(output)
    
    # Extract Public Key (simple regex or string search)
    # Output format:
    # Wallet generated successfully!
    # Private Key (saved to wallet_key.hex): ...
    # Public Key: <pub_key>
    # Address: <address>
    
    match = re.search(r"Public Key: ([a-f0-9]+)", output)
    if not match:
        print("Failed to extract Public Key")
        sys.exit(1)
    public_key = match.group(1)
    
    match_addr = re.search(r"Address: (0x[a-f0-9]+)", output)
    if not match_addr:
        print("Failed to extract Address")
        sys.exit(1)
    address = match_addr.group(1)
    
    print(f"\nCaptured Public Key: {public_key[:20]}...")
    print(f"Captured Address: {address}")

    # 2. Sign Message
    message = "Transfer 10 ETH"
    print(f"\n[2] Signing Message: '{message}'...")
    output = run_command(f'python wallet.py sign "{message}"')
    print(output)
    
    # Extract Signature
    # Output format:
    # Message: ...
    # Signature: <signature>
    match_sig = re.search(r"Signature: ([a-f0-9]+)", output)
    if not match_sig:
        print("Failed to extract Signature")
        sys.exit(1)
    signature = match_sig.group(1)
    print(f"Captured Signature: {signature[:20]}...")

    # 3. Verify Signature
    print(f"\n[3] Verifying Signature...")
    # Verify using the saved wallet (implicit public key)
    output = run_command(f'python wallet.py verify "{message}" "{signature}"')
    print(f"Verification Output (Implicit): {output}")
    
    if "Signature is VALID" not in output:
        print("Verification failed (Implicit)!")
        sys.exit(1)

    # Verify using explicit public key
    print(f"\n[4] Verifying Signature with Explicit Public Key...")
    output = run_command(f'python wallet.py verify "{message}" "{signature}" --public-key {public_key}')
    print(f"Verification Output (Explicit): {output}")

    if "Signature is VALID" not in output:
        print("Verification failed (Explicit)!")
        sys.exit(1)
        
    print("\n[SUCCESS] All checks passed!")

if __name__ == "__main__":
    main()
