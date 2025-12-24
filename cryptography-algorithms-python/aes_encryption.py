from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad
import base64

def encrypt_aes(plaintext, key=None):
    if key is None:
        key = get_random_bytes(32)  # AES-256
    cipher = AES.new(key, AES.MODE_CBC)
    ct_bytes = cipher.encrypt(pad(plaintext.encode(), AES.block_size))
    iv = base64.b64encode(cipher.iv).decode('utf-8')
    ct = base64.b64encode(ct_bytes).decode('utf-8')
    key_b64 = base64.b64encode(key).decode('utf-8')
    return {'iv': iv, 'ciphertext': ct, 'key': key_b64}

def decrypt_aes(enc_data, key_b64):
    key = base64.b64decode(key_b64)
    iv = base64.b64decode(enc_data['iv'])
    ct = base64.b64decode(enc_data['ciphertext'])
    cipher = AES.new(key, AES.MODE_CBC, iv)
    pt = unpad(cipher.decrypt(ct), AES.block_size)
    return pt.decode()

# Demo
if __name__ == "__main__":
    message = "This is a secret message!"
    print("Original:", message)
    encrypted = encrypt_aes(message)
    print("\nEncrypted:", encrypted)
    decrypted = decrypt_aes(encrypted, encrypted['key'])
    print("\nDecrypted:", decrypted)