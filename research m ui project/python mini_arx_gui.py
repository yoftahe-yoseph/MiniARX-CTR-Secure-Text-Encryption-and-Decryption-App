import tkinter as tk
from tkinter import messagebox, scrolledtext
import os
import random

# === MiniARX Helper Functions ===
def rotate_left(x, n, bits=32):
    return ((x << n) & (2**bits - 1)) | (x >> (bits - n))

def bytes_to_u32_list(b):
    return [int.from_bytes(b[i:i+4], "big") for i in range(0, len(b), 4)]

def u32_list_to_bytes(lst):
    return b"".join(x.to_bytes(4, "big") for x in lst)

def u64_from_bytes(b):
    return int.from_bytes(b, "big")

def u64_to_bytes(x):
    return x.to_bytes(8, "big")

# === MiniARX Key Schedule & Cipher ===
def key_schedule(words):
    rounds = []
    for i in range(8):
        rounds.append([(w + i) & 0xFFFFFFFF for w in words])
    return rounds

def encrypt_block(block, SK):
    x = (block >> 32) & 0xFFFFFFFF
    y = block & 0xFFFFFFFF
    for r in SK:
        x = (rotate_left(x + r[0], 5) ^ y) & 0xFFFFFFFF
        y = (rotate_left(y + r[1], 7) ^ x) & 0xFFFFFFFF
    return (x << 32) | y

def decrypt_block(block, SK):
    x = (block >> 32) & 0xFFFFFFFF
    y = block & 0xFFFFFFFF
    for r in reversed(SK):
        y = rotate_left(y ^ x, 32 - 7)
        y = (y - r[1]) & 0xFFFFFFFF
        x = rotate_left(x ^ y, 32 - 5)
        x = (x - r[0]) & 0xFFFFFFFF
    return (x << 32) | y

def encrypt_ctr(plaintext: bytes, key: bytes, nonce: bytes) -> bytes:
    if len(nonce) != 4:
        raise ValueError("Nonce must be 4 bytes")
    SK = key_schedule(bytes_to_u32_list(key))
    out = bytearray()
    counter = 0
    for i in range(0, len(plaintext), 8):
        ctr_block = nonce + counter.to_bytes(4, "big")
        keystream = encrypt_block(u64_from_bytes(ctr_block), SK)
        ks_bytes = u64_to_bytes(keystream)
        block = plaintext[i:i+8]
        xored = bytes(a ^ b for a, b in zip(block, ks_bytes[:len(block)]))
        out += xored
        counter = (counter + 1) & 0xFFFFFFFF
    return bytes(out)

# === GUI ===
def encrypt_message():
    msg = text_input.get("1.0", tk.END).strip()
    if not msg:
        messagebox.showwarning("Input Error", "Please enter a message.")
        return
    
    key = os.urandom(16)
    nonce = os.urandom(4)
    ciphertext = encrypt_ctr(msg.encode(), key, nonce)
    
    text_output.delete("1.0", tk.END)
    text_output.insert(tk.END, f"Ciphertext (hex): {ciphertext.hex()}\n")
    text_output.insert(tk.END, f"Key (hex): {key.hex()}\n")
    text_output.insert(tk.END, f"Nonce (hex): {nonce.hex()}\n")

def decrypt_message():
    msg = text_input.get("1.0", tk.END).strip()
    if not msg:
        messagebox.showwarning("Input Error", "Please paste ciphertext in hex.")
        return
    
    try:
        ciphertext = bytes.fromhex(msg)
        key_hex = key_entry.get().strip()
        nonce_hex = nonce_entry.get().strip()
        
        key = bytes.fromhex(key_hex)
        nonce = bytes.fromhex(nonce_hex)
        decrypted = encrypt_ctr(ciphertext, key, nonce)
        
        text_output.delete("1.0", tk.END)
        text_output.insert(tk.END, f"Decrypted Text: {decrypted.decode(errors='ignore')}")
    except Exception as e:
        messagebox.showerror("Error", f"Decryption failed: {e}")

# === Main Window ===
root = tk.Tk()
root.title("MiniARX Encryption System")
root.geometry("700x600")
root.configure(bg="#f0f4f7")

tk.Label(root, text="MiniARX Encryption System", font=("Arial", 16, "bold"), bg="#f0f4f7").pack(pady=10)

tk.Label(root, text="Enter Message:", bg="#f0f4f7").pack()
text_input = scrolledtext.ScrolledText(root, width=70, height=6)
text_input.pack(pady=5)

tk.Button(root, text="Encrypt", bg="#4caf50", fg="white", width=15, command=encrypt_message).pack(pady=5)

tk.Label(root, text="For Decryption, enter Key and Nonce (in hex):", bg="#f0f4f7").pack(pady=10)
tk.Label(root, text="Key:", bg="#f0f4f7").pack()
key_entry = tk.Entry(root, width=60)
key_entry.pack()
tk.Label(root, text="Nonce:", bg="#f0f4f7").pack()
nonce_entry = tk.Entry(root, width=60)
nonce_entry.pack()

tk.Button(root, text="Decrypt", bg="#2196f3", fg="white", width=15, command=decrypt_message).pack(pady=5)

tk.Label(root, text="Output:", bg="#f0f4f7").pack()
text_output = scrolledtext.ScrolledText(root, width=70, height=10)
text_output.pack(pady=10)

root.mainloop()
