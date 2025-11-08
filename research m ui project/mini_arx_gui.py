import tkinter as tk
from tkinter import messagebox, scrolledtext
from secrets import token_bytes
import struct

# --- Helper Functions ---

def xor_bytes(a, b):
    """XOR two byte arrays."""
    return bytes(x ^ y for x, y in zip(a, b))

def keystream_block(key: bytes, nonce: bytes, counter: int) -> bytes:
    """
    Generate a simple deterministic keystream block from key, nonce, and counter.
    Not cryptographically secure but reversible for demo purposes.
    """
    # Combine nonce, counter, and key to form 16 bytes
    data = nonce + counter.to_bytes(4, "big") + key[:8]
    # Simple pseudo-keystream using a reversible pattern
    return bytes(((b * 37 + 17) % 256) for b in data[:8])

def ctr_crypt(data: bytes, key: bytes, nonce: bytes) -> bytes:
    """
    Proper reversible CTR encryption/decryption.
    """
    out = bytearray()
    counter = 0
    for i in range(0, len(data), 8):
        block = data[i:i+8]
        ks = keystream_block(key, nonce, counter)
        out += xor_bytes(block, ks[:len(block)])
        counter += 1
    return bytes(out)

# --- GUI Application ---

class MiniARXApp:
    def __init__(self, root):
        self.root = root
        self.root.title("MiniARX Encryption & Decryption Tool")
        self.root.geometry("650x500")
        self.root.config(bg="#f4f4f4")

        tk.Label(root, text="Enter your message:", font=("Arial", 12, "bold"), bg="#f4f4f4").pack(pady=5)
        self.input_text = scrolledtext.ScrolledText(root, height=4, width=70)
        self.input_text.pack(pady=5)

        frame = tk.Frame(root, bg="#f4f4f4")
        frame.pack(pady=10)
        tk.Button(frame, text="Encrypt", command=self.encrypt_message, bg="#4CAF50", fg="white", font=("Arial", 10, "bold"), width=15).grid(row=0, column=0, padx=10)
        tk.Button(frame, text="Decrypt", command=self.decrypt_message, bg="#2196F3", fg="white", font=("Arial", 10, "bold"), width=15).grid(row=0, column=1, padx=10)

        tk.Label(root, text="Output:", font=("Arial", 12, "bold"), bg="#f4f4f4").pack(pady=5)
        self.output_box = scrolledtext.ScrolledText(root, height=12, width=70)
        self.output_box.pack(pady=5)

        # Store last used values
        self.last_key = None
        self.last_nonce = None
        self.last_cipher = None

    def encrypt_message(self):
        msg = self.input_text.get("1.0", tk.END).strip()
        if not msg:
            messagebox.showwarning("Input Required", "Please enter a message to encrypt.")
            return

        key = token_bytes(16)
        nonce = token_bytes(4)
        ciphertext = ctr_crypt(msg.encode(), key, nonce)

        self.last_key = key
        self.last_nonce = nonce
        self.last_cipher = ciphertext

        output = (
            f"--- ENCRYPTED ---\n"
            f"Ciphertext (hex): {ciphertext.hex()}\n"
            f"Key (hex):        {key.hex()}\n"
            f"Nonce (hex):      {nonce.hex()}\n"
            f"------------------"
        )
        self.output_box.delete("1.0", tk.END)
        self.output_box.insert(tk.END, output)

    def decrypt_message(self):
        if not self.last_cipher or not self.last_key or not self.last_nonce:
            messagebox.showwarning("Missing Data", "You must first encrypt a message before decrypting.")
            return

        recovered = ctr_crypt(self.last_cipher, self.last_key, self.last_nonce)
        output = (
            f"--- DECRYPTED ---\n"
            f"Recovered Text: {recovered.decode(errors='ignore')}\n"
            f"Key (hex):      {self.last_key.hex()}\n"
            f"Nonce (hex):    {self.last_nonce.hex()}\n"
            f"------------------"
        )
        self.output_box.delete("1.0", tk.END)
        self.output_box.insert(tk.END, output)

# --- MAIN ---
if __name__ == "__main__":
    root = tk.Tk()
    app = MiniARXApp(root)
    root.mainloop()
