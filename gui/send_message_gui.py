"""
send_message_gui.py

GUI komponenta (Tkinter) za slanje poruke:
    - unos teksta poruke (ili učitavanje iz fajla)
    - izbor: potpisivanje (+ koji privatni ključ), enkripcija (+ koji
      javni ključ primaoca i koji simetrični algoritam), kompresija, radix-64
    - traženje lozinke privatnog ključa kada je potrebna
    - čuvanje rezultujuće datoteke na izabranu destinaciju

Samostalno pokretanje (za testiranje ovog koraka):
    python -m gui.send_message_gui
"""

import os
import sys
import tkinter as tk
from tkinter import ttk, messagebox, filedialog, simpledialog

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from crypto.keyring_manager import KeyRingManager, WrongPassphraseError, KeyRingError
from crypto import message_codec as codec
from crypto.pgp_message import send_message, PGPMessageError


class SendMessageFrame(tk.Frame):
    def __init__(self, parent):
        super().__init__(parent)
        self.km = KeyRingManager()
        self._build_ui()
        self.refresh_key_lists()

    def _build_ui(self):
        pad = {"padx": 8, "pady": 4}

        # --- Tekst poruke ---
        tk.Label(self, text="Poruka:", font=("Arial", 11, "bold")).grid(row=0, column=0, sticky="w", **pad)
        self.text_area = tk.Text(self, width=70, height=10, wrap="word")
        self.text_area.grid(row=1, column=0, columnspan=3, padx=8, pady=4)

        tk.Button(self, text="Učitaj poruku iz fajla...", command=self.on_load_from_file).grid(
            row=2, column=0, sticky="w", **pad)

        # --- Potpisivanje ---
        sign_frame = tk.LabelFrame(self, text="Autentičnost (potpis)")
        sign_frame.grid(row=3, column=0, columnspan=3, sticky="we", padx=8, pady=6)

        self.sign_var = tk.BooleanVar(value=True)
        tk.Checkbutton(sign_frame, text="Potpiši poruku", variable=self.sign_var,
                        command=self._update_enabled_state).grid(row=0, column=0, sticky="w", padx=6, pady=4)

        tk.Label(sign_frame, text="Privatni ključ pošiljaoca:").grid(row=1, column=0, sticky="w", padx=6)
        self.sender_key_combo = ttk.Combobox(sign_frame, width=55, state="readonly")
        self.sender_key_combo.grid(row=1, column=1, sticky="w", padx=6, pady=4)

        # --- Enkripcija ---
        enc_frame = tk.LabelFrame(self, text="Tajnost (enkripcija)")
        enc_frame.grid(row=4, column=0, columnspan=3, sticky="we", padx=8, pady=6)

        self.encrypt_var = tk.BooleanVar(value=True)
        tk.Checkbutton(enc_frame, text="Enkriptuj poruku", variable=self.encrypt_var,
                        command=self._update_enabled_state).grid(row=0, column=0, sticky="w", padx=6, pady=4)

        tk.Label(enc_frame, text="Javni ključ primaoca:").grid(row=1, column=0, sticky="w", padx=6)
        self.recipient_key_combo = ttk.Combobox(enc_frame, width=55, state="readonly")
        self.recipient_key_combo.grid(row=1, column=1, sticky="w", padx=6, pady=4)

        tk.Label(enc_frame, text="Simetrični algoritam:").grid(row=2, column=0, sticky="w", padx=6)
        self.algo_var = tk.StringVar(value=codec.SYM_ALGO_NAMES[codec.SYM_ALGO_AES128])
        self.algo_combo = ttk.Combobox(
            enc_frame, width=20, state="readonly", textvariable=self.algo_var,
            values=list(codec.SYM_ALGO_IDS_BY_NAME.keys()),
        )
        self.algo_combo.grid(row=2, column=1, sticky="w", padx=6, pady=4)

        # --- Dodatne opcije ---
        extra_frame = tk.LabelFrame(self, text="Dodatne opcije")
        extra_frame.grid(row=5, column=0, columnspan=3, sticky="we", padx=8, pady=6)

        self.compress_var = tk.BooleanVar(value=True)
        tk.Checkbutton(extra_frame, text="Kompresija", variable=self.compress_var).grid(
            row=0, column=0, sticky="w", padx=6, pady=4)

        self.radix64_var = tk.BooleanVar(value=True)
        tk.Checkbutton(extra_frame, text="Radix-64 (ASCII armor)", variable=self.radix64_var).grid(
            row=0, column=1, sticky="w", padx=6, pady=4)

        # --- Dugme za slanje ---
        tk.Button(self, text="Pošalji (sačuvaj poruku u fajl)", font=("Arial", 10, "bold"),
                   command=self.on_send).grid(row=6, column=0, columnspan=3, pady=12)

        self._update_enabled_state()

    def _update_enabled_state(self):
        self.sender_key_combo.configure(state="readonly" if self.sign_var.get() else "disabled")
        state = "readonly" if self.encrypt_var.get() else "disabled"
        self.recipient_key_combo.configure(state=state)
        self.algo_combo.configure(state=state)

    def refresh_key_lists(self):
        """Poziva se pri otvaranju ekrana da prstenovi ključeva budu ažurni
        (npr. ako je korisnik u međuvremenu generisao/uvezao nov ključ)."""
        private_entries = self.km.list_private_keys()
        self._sender_map = {
            f"{e['name']} <{e['email']}> [{e['key_id']}]": e["key_id"] for e in private_entries
        }
        self.sender_key_combo["values"] = list(self._sender_map.keys())
        if self._sender_map:
            self.sender_key_combo.current(0)

        public_entries = self.km.list_public_keys()
        self._recipient_map = {}
        for e in public_entries:
            label = f"{e['name']} <{e['email']}> [{e['key_id']}]"
            if e.get("is_expired"):
                label += "  (ZASTAREO — ne može za enkripciju)"
            self._recipient_map[label] = e["key_id"]
        self.recipient_key_combo["values"] = list(self._recipient_map.keys())
        if self._recipient_map:
            self.recipient_key_combo.current(0)

    def on_load_from_file(self):
        path = filedialog.askopenfilename(title="Izaberi tekstualni fajl sa porukom",
                                           filetypes=[("Tekstualni fajlovi", "*.txt"), ("Svi fajlovi", "*.*")])
        if not path:
            return
        try:
            with open(path, "r", encoding="utf-8") as f:
                content = f.read()
            self.text_area.delete("1.0", "end")
            self.text_area.insert("1.0", content)
        except (UnicodeDecodeError, OSError) as e:
            messagebox.showerror("Greška", f"Ne mogu da učitam fajl: {e}")

    def on_send(self):
        message_text = self.text_area.get("1.0", "end-1c")
        if not message_text.strip():
            messagebox.showwarning("Napomena", "Poruka je prazna.")
            return

        do_sign = self.sign_var.get()
        do_encrypt = self.encrypt_var.get()

        if not do_sign and not do_encrypt:
            messagebox.showwarning("Napomena", "Poruka mora biti bar potpisana ili enkriptovana (ili oboje).")
            return

        sender_key_id = None
        sender_passphrase = None
        if do_sign:
            selection = self.sender_key_combo.get()
            if not selection:
                messagebox.showwarning("Napomena", "Izaberi privatni ključ pošiljaoca.")
                return
            sender_key_id = self._sender_map[selection]
            sender_passphrase = simpledialog.askstring(
                "Lozinka", "Unesi lozinku privatnog ključa za potpisivanje:", parent=self, show="*")
            if sender_passphrase is None:
                return

        recipient_key_id = None
        symmetric_algo_id = None
        if do_encrypt:
            selection = self.recipient_key_combo.get()
            if not selection:
                messagebox.showwarning("Napomena", "Izaberi javni ključ primaoca.")
                return
            recipient_key_id = self._recipient_map[selection]
            if self.km.is_key_expired(recipient_key_id):
                messagebox.showerror(
                    "Greška",
                    "Izabrani ključ primaoca je označen kao ZASTAREO i ne može se "
                    "koristiti za novu enkripciju. Zamoli primaoca za nov ključ, ili "
                    "izaberi drugi.")
                return
            symmetric_algo_id = codec.SYM_ALGO_IDS_BY_NAME[self.algo_var.get()]

        try:
            packet_bytes = send_message(
                self.km, message_text.encode("utf-8"),
                do_sign=do_sign, sender_key_id=sender_key_id, sender_passphrase=sender_passphrase,
                do_encrypt=do_encrypt, recipient_key_id=recipient_key_id, symmetric_algo_id=symmetric_algo_id,
                do_compress=self.compress_var.get(), do_radix64=self.radix64_var.get(),
            )
        except WrongPassphraseError as e:
            messagebox.showerror("Greška", str(e))
            return
        except (ValueError, PGPMessageError, KeyRingError) as e:
            messagebox.showerror("Greška", str(e))
            return

        default_ext = ".asc" if self.radix64_var.get() else ".pgp"
        dest_path = filedialog.asksaveasfilename(
            title="Sačuvaj poruku kao", defaultextension=default_ext,
            filetypes=[("PGP poruka", f"*{default_ext}"), ("Svi fajlovi", "*.*")],
        )
        if not dest_path:
            return

        try:
            with open(dest_path, "wb") as f:
                f.write(packet_bytes)
            messagebox.showinfo("Uspeh", f"Poruka je sačuvana u:\n{dest_path}")
        except OSError as e:
            messagebox.showerror("Greška", f"Čuvanje fajla nije uspelo: {e}")


if __name__ == "__main__":
    root = tk.Tk()
    root.title("PGP aplikacija — slanje poruke (test Korak 4)")
    root.geometry("620x640")
    frame = SendMessageFrame(root)
    frame.pack(fill="both", expand=True)
    root.lift()
    root.attributes("-topmost", True)
    root.after(300, lambda: root.attributes("-topmost", False))
    root.mainloop()
