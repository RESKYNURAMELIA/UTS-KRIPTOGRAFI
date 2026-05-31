import os
import hashlib
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

BLOCK_SIZE = 16

def get_key(password: str) -> bytes:
    return hashlib.sha256(password.encode()).digest()

def encrypt_file(file_path: str, password: str):
    if not os.path.exists(file_path):
        print(f"\n[Error] File '{file_path}' tidak ditemukan!")
        return

    key = get_key(password)
    cipher = AES.new(key, AES.MODE_CBC)
    iv = cipher.iv

    with open(file_path, 'rb') as f:
        plaintext_data = f.read()

    ciphertext = cipher.encrypt(pad(plaintext_data, BLOCK_SIZE))
    output_filename = file_path + ".enc"
    
    with open(output_filename, 'wb') as f:
        f.write(iv + ciphertext)
    
    print(f"\n[+] File berhasil dienkripsi menjadi: {output_filename}")

def decrypt_file(file_path: str, password: str):
    if not os.path.exists(file_path):
        print(f"\n[Error] File '{file_path}' tidak ditemukan!")
        return

    key = get_key(password)

    with open(file_path, 'rb') as f:
        file_content = f.read()

    iv = file_content[:16]
    ciphertext = file_content[16:]
    cipher = AES.new(key, AES.MODE_CBC, iv=iv)

    try:
        decrypted_data = unpad(cipher.decrypt(ciphertext), BLOCK_SIZE)
        output_name = file_path.replace(".enc", "_recovered.txt")
        
        with open(output_name, 'wb') as f:
            f.write(decrypted_data)

        print(f"\n[+] Dekripsi berhasil! File tersimpan sebagai: {output_name}")
        
    except (ValueError, KeyError):
        print("\n[!] Error: Password salah atau data rusak/dimodifikasi.")

if __name__ == "__main__":
    print("=" * 45)
    print("      AES FILE ENCRYPTOR & DECRYPTOR    ")
    print("=" * 45)
    print("[1] Enkripsi File (.txt)")
    print("[2] Dekripsi File (.enc)")
    pilihan = input("Pilih menu [1/2]: ")
    
    nama_file = input("Masukkan nama file target: ")
    password = input("Masukkan password/kunci: ")
    
    if pilihan == '1':
        encrypt_file(nama_file, password)
    elif pilihan == '2':
        decrypt_file(nama_file, password)
    else:
        print("Pilihan menu tidak valid.")