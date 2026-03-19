import os
import binascii

from rich.table import Table

from crypto.console import console
from crypto.pki import generate_keys, encrypt_session_key, decrypt_session_key
from crypto.packer import create_block, verify_integrity
from crypto.engine import encrypt_payload, decrypt_payload
from crypto.image_codec import binary_to_image, image_to_binary


def run():
    INPUT_FILE = "input_text.txt"
    if not os.path.exists(INPUT_FILE):
        console.print(f":cross_mark: [error]Error:[/error] [bold]{INPUT_FILE}[/bold] not found. Please create it first.")
        return

    with open(INPUT_FILE, "r", encoding="utf-8") as f:
        raw_content = f.read()

    console.rule("[bold cyan]PHASE 1[/bold cyan]: [yellow]SENDER SIDE (Hybrid Encryption)[/yellow]")

    console.print("[bold]Step 1[/bold] Generating RSA Key Pair and AES-256 session key...", style="info")
    private_key, public_key = generate_keys()
    session_key = os.urandom(32)
    console.print(f"   • Session Key (first 16 hex): [magenta]{binascii.hexlify(session_key[:8]).decode()}...[/magenta]")

    paragraphs = [p.strip() for p in raw_content.split('\n') if p.strip()]
    packaged_blocks = [create_block(p, i + 1) for i, p in enumerate(paragraphs)]
    console.print(f"[bold]Step 2[/bold] Packaged [green]{len(paragraphs)}[/green] blocks with SHA-256 hashes.")

    encrypted_data = encrypt_payload(packaged_blocks, session_key)
    console.print(f"[bold]Step 3[/bold] Encrypted blocks with AES-GCM. [cyan]{len(encrypted_data)}[/cyan] bytes output.")

    wrapped_key = encrypt_session_key(session_key, public_key)
    console.print(f"[bold]Step 4[/bold] Wrapped AES key with RSA public key. [cyan]{len(wrapped_key)}[/cyan] bytes.")

    key_len_bytes = len(wrapped_key).to_bytes(4, 'big')
    transmission = key_len_bytes + wrapped_key + encrypted_data
    console.print(f"[bold]Step 5[/bold] Assembled final payload. Total [cyan]{len(transmission)}[/cyan] bytes.")

    IMAGE_OUTPUT = "encrypted_image.png"
    console.print(f"[bold]Step 6[/bold] Encoding transmission into RGB image...")
    encoding_info = binary_to_image(transmission, IMAGE_OUTPUT)
    console.print(f"   • Image: [green]{encoding_info['image_dimensions'][0]}x{encoding_info['image_dimensions'][1]}[/green] pixels")
    console.print(f"   • Saved to: [bold green]{IMAGE_OUTPUT}[/bold green]")

    console.rule("[bold cyan]PHASE 2[/bold cyan]: [yellow]RECEIVER SIDE (Hybrid Decryption)[/yellow]")

    console.print(" [bold]Step 1[/bold] Decoding binary data from RGB image...")
    recovered_transmission = image_to_binary(IMAGE_OUTPUT)
    console.print(f"   • Recovered [green]{len(recovered_transmission)}[/green] bytes.")

    rec_key_len = int.from_bytes(recovered_transmission[:4], 'big')
    rec_wrapped_key = recovered_transmission[4:4 + rec_key_len]
    rec_cipher_data = recovered_transmission[4 + rec_key_len:]
    console.print(f"[bold]Step 2[/bold] Extracted wrapped key ([green]{rec_key_len}[/green] bytes).")

    recovered_aes_key = decrypt_session_key(rec_wrapped_key, private_key)
    console.print("[bold]Step 3[/bold] Unwrapped AES session key successfully.")

    decrypted_raw_list = decrypt_payload(rec_cipher_data, recovered_aes_key)
    console.print(f"[bold]Step 4[/bold] Decrypted [green]{len(decrypted_raw_list)}[/green] blocks.")

    console.print("[bold]Step 5[/bold] Verifying block integrity:")

    ok_count = 0
    fail_count = 0

    for raw_bytes in decrypted_raw_list:
        try:
            data = verify_integrity(raw_bytes)
            ok_count += 1
            console.print(f"   [success][bold]OK[/bold][/success] Block [cyan]{data['id']}[/cyan] verified: [green]{data['hash'][:10]}...[/green]")
            console.print(f"        Data: [white]{data['data']}[/white]")
        except Exception as e:
            fail_count += 1
            console.print(f"   [error][bold]FAILED[/bold][/error] {e}")

    # Report table
    report_table = Table(title="Transmission Summary", title_style="bold cyan")
    report_table.add_column("Metric", style="bold cyan", no_wrap=True)
    report_table.add_column("Value", style="magenta")

    report_table.add_row("Input paragraphs", str(len(paragraphs)))
    report_table.add_row("Encrypted bytes", str(len(encrypted_data)))
    report_table.add_row("Wrapped key bytes", str(len(wrapped_key)))
    report_table.add_row("Payload bytes", str(len(transmission)))
    report_table.add_row("Image dims", f"{encoding_info['image_dimensions'][0]}x{encoding_info['image_dimensions'][1]}")
    report_table.add_row("Recovered bytes from image", str(len(recovered_transmission)))
    report_table.add_row("Decrypted blocks", str(len(decrypted_raw_list)))
    report_table.add_row("Integrity OK", str(ok_count))
    report_table.add_row("Integrity FAIL", str(fail_count))

    console.rule("[bold green]SUMMARY REPORT[/bold green]")
    console.print(report_table)


if __name__ == "__main__":
    run()
