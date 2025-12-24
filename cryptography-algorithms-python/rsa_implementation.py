from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP
import base64

def generate_rsa_keys():
    key = RSA.generate(2048)
    private_key = key.export_key()
    public_key = key.publickey().export_key()
    return private_key, public_key

def encrypt_rsa(message, public_key_pem):
    public_key = RSA.import_key(public_key_pem)
    cipher = PKCS1_OAEP.new(public_key)
    ciphertext = cipher.encrypt(message.encode())
    return base64.b64encode(ciphertext).decode()

def decrypt_rsa(encrypted_b64, private_key_pem):
    private_key = RSA.import_key(private_key_pem)
    cipher = PKCS1_OAEP.new(private_key)
    ciphertext = base64.b64decode(encrypted_b64)
    plaintext = cipher.decrypt(ciphertext)
    return plaintext.decode()

# Demo
if __name__ == "__main__":
    priv, pub = generate_rsa_keys()
    print("Public Key:\n", pub.decode())
    
    message = "Confidential data using RSA"
    encrypted = encrypt_rsa(message, pub)
    print("\nEncrypted:", encrypted)
    
    decrypted = decrypt_rsa(encrypted, priv)
    print("\nDecrypted:", decrypted)