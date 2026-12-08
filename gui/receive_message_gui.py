"""
receive_message_gui.py

GUI komponenta (Tkinter) za prijem poruke:
    - korisnik bira fajl (.asc / .pgp / bilo koji)
    - aplikacija prepoznaje koje su usluge korišćene (potpis/enkripcija/
      kompresija/radix-64), traži lozinku privatnog ključa ako je potrebno
    - prikazuje status verifikacije potpisa i podatke o potpisniku
    - u slučaju greške (loša lozinka, oštećen fajl, nepoznat ključ),
      prikazuje jasnu poruku o grešci
    - omogućava čuvanje dekriptovane/originalne poruke na disk

Samostalno pokretanje (za testiranje ovog koraka):
    python -m gui.receive_message_gui
"""

import os
import sys
import tkinter as tk
from tkinter import ttk, messagebox, filedialog, simpledialog

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from crypto.keyring_manager import KeyRingManager, WrongPassphraseError, KeyRingError
from crypto.pgp_message import receive_message, PGPMessageError


class ReceiveMessageFrame(tk.Frame):
    def __init__(self, parent):
        super().__init__(parent)
        self.km = KeyRingManager()
        self._last_plaintext = None
        self._build_ui()

    def _build_ui(self):
        pad = {"padx": 8, "pady": 4}

        tk.Button(self, text="Učitaj poruku iz fajla...", font=("Arial", 10, "bold"),
                   command=self.on_load_message).grid(row=0, column=0, sticky="w", **pad)

        # --- Status usluga koje su prepoznate u fajlu ---
        status_frame = tk.LabelFrame(self, text="Prepoznate usluge u fajlu")
        status_frame.grid(row=1, column=0, sticky="we", padx=8, pady=6)

        self.signed_label = tk.Label(status_frame, text="Potpisano: —")
        self.signed_label.grid(row=0, column=0, sticky="w", padx=6, pady=2)
        self.encrypted_label = tk.Label(status_frame, text="Enkriptovano: —")
        self.encrypted_label.grid(row=1, column=0, sticky="w", padx=6, pady=2)
        self.compressed_label = tk.Label(status_frame, text="Kompresovano: —")
        self.compressed_label.grid(row=2, column=0, sticky="w", padx=6, pady=2)

        # --- Status verifikacije potpisa ---
        verify_frame = tk.LabelFrame(self, text="Verifikacija potpisa")
        verify_frame.grid(row=2, column=0, sticky="we", padx=8, pady=6)

        self.signature_status_label = tk.Label(verify_frame, text="—", font=("Arial", 10, "bold"))
        self.signature_status_label.grid(row=0, column=0, sticky="w", padx=6, pady=4)
        self.signer_info_label = tk.Label(verify_frame, text="")
        self.signer_info_label.grid(row=1, column=0, sticky="w", padx=6, pady=2)

        # --- Sadržaj poruke ---
        tk.Label(self, text="Sadržaj poruke:", font=("Arial", 11, "bold")).grid(
            row=3, column=0, sticky="w", padx=8, pady=(10, 0))
        self.text_area = tk.Text(self, width=70, height=12, wrap="word", state="disabled")
        self.text_area.grid(row=4, column=0, padx=8, pady=4)

        self.save_button = tk.Button(self, text="Sačuvaj poruku kao...", command=self.on_save_message,
                                       state="disabled")
        self.save_button.grid(row=5, column=0, sticky="w", padx=8, pady=8)

    def _reset_status(self):
        self.signed_label.config(text="Potpisano: —")
        self.encrypted_label.config(text="Enkriptovano: —")
        self.compressed_label.config(text="Kompresovano: —")
        self.signature_status_label.config(text="—", fg="black")
        self.signer_info_label.config(text="")
        self.text_area.configure(state="normal")
        self.text_area.delete("1.0", "end")
        self.text_area.configure(state="disabled")
        self.save_button.configure(state="disabled")
        self._last_plaintext = None

    def _ask_recipient_passphrase(self):
        """Callback koji se prosleđuje receive_message() - GUI dijalog za lozinku."""
        return simpledialog.askstring(
            "Lozinka", "Poruka je enkriptovana. Unesi lozinku svog privatnog ključa:",
            parent=self, show="*")

    def on_load_message(self):
        path = filedialog.askopenfilename(
            title="Izaberi PGP poruku",
            filetypes=[("PGP poruke", "*.asc *.pgp"), ("Svi fajlovi", "*.*")],
        )
        if not path:
            return

        self._reset_status()

        try:
            with open(path, "rb") as f:
                file_bytes = f.read()
        except OSError as e:
            messagebox.showerror("Greška", f"Ne mogu da učitam fajl: {e}")
            return

        try:
            result = receive_message(self.km, file_bytes, self._ask_recipient_passphrase)
        except WrongPassphraseError as e:
            messagebox.showerror("Greška pri dekripciji", str(e))
            return
        except PGPMessageError as e:
            messagebox.showerror("Greška", f"Poruka nije mogla biti obrađena:\n{e}")
            return
        except KeyRingError as e:
            messagebox.showerror("Greška", str(e))
            return
        except Exception as e:
            # Poslednja linija odbrane - fajl je npr. potpuno neispravnog formata.
            messagebox.showerror("Greška", f"Neočekivana greška pri obradi fajla:\n{e}")
            return

        # --- Prikaz prepoznatih usluga ---
        self.signed_label.config(text=f"Potpisano: {'Da' if result.was_signed else 'Ne'}")
        self.encrypted_label.config(text=f"Enkriptovano: {'Da' if result.was_encrypted else 'Ne'}")
        self.compressed_label.config(text=f"Kompresovano: {'Da' if result.was_compressed else 'Ne'}")

        # --- Prikaz statusa potpisa ---
        if result.was_signed:
            if not result.signer_known:
                self.signature_status_label.config(
                    text="⚠ Potpisnik nepoznat (javni ključ nije u prstenu)", fg="orange")
                self.signer_info_label.config(text=f"Key ID potpisnika: {result.signer_key_id}")
            elif result.signature_valid:
                self.signature_status_label.config(text="✔ Potpis je VALIDAN", fg="green")
                self.signer_info_label.config(
                    text=f"Potpisao: {result.signer_name} <{result.signer_email}> [{result.signer_key_id}]")
            else:
                self.signature_status_label.config(text="✘ Potpis NIJE validan (poruka je izmenjena)", fg="red")
                self.signer_info_label.config(
                    text=f"Navodni potpisnik: {result.signer_name} <{result.signer_email}>")
        else:
            self.signature_status_label.config(text="Poruka nije potpisana.", fg="black")

        # --- Prikaz sadržaja poruke ---
        try:
            text_content = result.plaintext.decode("utf-8")
            self.text_area.configure(state="normal")
            self.text_area.insert("1.0", text_content)
            self.text_area.configure(state="disabled")
        except UnicodeDecodeError:
            self.text_area.configure(state="normal")
            self.text_area.insert("1.0", "[Sadržaj nije tekstualan - koristi 'Sačuvaj poruku kao' da ga sačuvaš.]")
            self.text_area.configure(state="disabled")

        self._last_plaintext = result.plaintext
        self.save_button.configure(state="normal")

    def on_save_message(self):
        if self._last_plaintext is None:
            return
        path = filedialog.asksaveasfilename(title="Sačuvaj poruku kao", defaultextension=".txt",
                                             filetypes=[("Tekstualni fajl", "*.txt"), ("Svi fajlovi", "*.*")])
        if not path:
            return
        try:
            with open(path, "wb") as f:
                f.write(self._last_plaintext)
            messagebox.showinfo("Uspeh", f"Poruka je sačuvana u:\n{path}")
        except OSError as e:
            messagebox.showerror("Greška", f"Čuvanje fajla nije uspelo: {e}")


if __name__ == "__main__":
    root = tk.Tk()
    root.title("PGP aplikacija — prijem poruke (test Korak 5)")
    root.geometry("620x640")
    frame = ReceiveMessageFrame(root)
    frame.pack(fill="both", expand=True)
    root.lift()
    root.attributes("-topmost", True)
    root.after(300, lambda: root.attributes("-topmost", False))
    root.mainloop()
