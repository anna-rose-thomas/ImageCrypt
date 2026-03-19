import os
import binascii
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from .config import IV_SIZE, BLOCK_HEADER_SIZE

from crypto.console import console

def encrypt_payload(packaged_blocks: list, key: bytes):
    aesgcm = AESGCM(key)
    final_payload = b""
    for idx, block_bytes in enumerate(packaged_blocks):
        iv = os.urandom(IV_SIZE)
        ciphertext = aesgcm.encrypt(iv, block_bytes, None)
        size = len(iv) + len(ciphertext)
        size_header = size.to_bytes(BLOCK_HEADER_SIZE, 'big')
        final_payload += size_header + iv + ciphertext

        console.rule(f"[yellow]BLOCK {idx + 1}[/yellow] - [green]Encryption[/green]")
        console.print(f"   • Plaintext (JSON): [white]{block_bytes.decode('utf-8')}[/white]")
        console.print(f"   • Plaintext Size: [cyan]{len(block_bytes)}[/cyan] bytes")

        console.print(f"   • Size Header (4 bytes): [magenta]{binascii.hexlify(size_header).decode()}[/magenta]")
        console.print(f"   • IV (12 bytes): [magenta]{binascii.hexlify(iv).decode()}[/magenta]")
        console.print(f"   • Ciphertext ({len(ciphertext)} bytes): [magenta]{binascii.hexlify(ciphertext[:32]).decode()}...[/magenta]")
        console.print(f"   • Total Block Size: [cyan]{4 + len(iv) + len(ciphertext)}[/cyan] bytes")
    return final_payload

def decrypt_payload(binary_stream: bytes, key: bytes):
    aesgcm = AESGCM(key)
    decrypted_blocks = []
    offset = 0
    block_num = 0
    while offset < len(binary_stream):
        if len(binary_stream) - offset < BLOCK_HEADER_SIZE: break
        block_num += 1
        size = int.from_bytes(binary_stream[offset:offset+BLOCK_HEADER_SIZE], 'big')
        size_header = binary_stream[offset:offset+BLOCK_HEADER_SIZE]
        offset += BLOCK_HEADER_SIZE
        chunk = binary_stream[offset:offset+size]
        iv = chunk[:IV_SIZE]
        ciphertext = chunk[IV_SIZE:]
        offset += size
        console.rule(f"[yellow]BLOCK {block_num}[/yellow] - [red]Before Decryption[/red]")
        console.print(f"   • Size Header (4 bytes): [magenta]{binascii.hexlify(size_header).decode()}[/magenta]")
        console.print(f"   • IV (12 bytes): [magenta]{binascii.hexlify(iv).decode()}[/magenta]")
        console.print(f"   • Ciphertext ({len(ciphertext)} bytes): [magenta]{binascii.hexlify(ciphertext[:32]).decode()}...[/magenta]")
        console.print(f"   • Total Block Size: [cyan]{4 + len(iv) + len(ciphertext)}[/cyan] bytes")
        try:
            decrypted_bytes = aesgcm.decrypt(iv, ciphertext, None)
            decrypted_blocks.append(decrypted_bytes)
            
            console.rule(f"[yellow]BLOCK {block_num}[/yellow] - [green]After Decryption[/green]")
            console.print(f"   • Plaintext (JSON): [white]{decrypted_bytes.decode('utf-8')}[/white]")
            console.print(f"   • Plaintext Size: [cyan]{len(decrypted_bytes)}[/cyan] bytes")
        except Exception as e:
            console.print(f"   [error]DECRYPTION FAILED:[/error] {e}")
            decrypted_blocks.append(b'{"error": "AUTH_FAILURE"}')
    return decrypted_blocks