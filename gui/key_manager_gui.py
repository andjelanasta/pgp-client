"""
key_manager_gui.py

GUI komponenta (Tkinter) za upravljanje ključevima:
    - prikaz prstena javnih ključeva
    - prikaz prstena privatnih ključeva
    - generisanje novog para
    - uvoz javnog ključa / celog para
    - izvoz javnog ključa / celog para
    - brisanje ključa

Ovaj fajl se može pokrenuti samostalno (za testiranje ovog koraka) preko:
    python -m gui.key_manager_gui
a kasnije će `KeyManagerFrame` biti ugrađen kao tab u glavnom prozoru aplikacije.
"""

import os
import sys
import tkinter as tk
from tkinter import ttk, messagebox, filedialog, simpledialog

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from crypto.keyring_manager import KeyRingManager, KeyRingError, WrongPassphraseError


class GenerateKeyDialog(tk.Toplevel):
    """Dijalog za unos podataka pri generisanju novog para ključeva."""

    def __init__(self, parent):
        super().__init__(parent)
        self.title("Generisanje novog para ključeva")
        self.resizable(False, False)
        self.result = None  # (name, email, key_size, passphrase)
        self.grab_set()  # modalni dijalog

        pad = {"padx": 10, "pady": 5}

        tk.Label(self, text="Ime i prezime:").grid(row=0, column=0, sticky="e", **pad)
        self.name_entry = tk.Entry(self, width=30)
        self.name_entry.grid(row=0, column=1, **pad)

        tk.Label(self, text="Email:").grid(row=1, column=0, sticky="e", **pad)
        self.email_entry = tk.Entry(self, width=30)
        self.email_entry.grid(row=1, column=1, **pad)

        tk.Label(self, text="Veličina ključa:").grid(row=2, column=0, sticky="e", **pad)
        self.key_size_var = tk.StringVar(value="2048")
        size_frame = tk.Frame(self)
        tk.Radiobutton(size_frame, text="1024", variable=self.key_size_var, value="1024").pack(side="left")
        tk.Radiobutton(size_frame, text="2048", variable=self.key_size_var, value="2048").pack(side="left")
        size_frame.grid(row=2, column=1, sticky="w", **pad)

        tk.Label(self, text="Lozinka:").grid(row=3, column=0, sticky="e", **pad)
        self.pass_entry = tk.Entry(self, width=30, show="*")
        self.pass_entry.grid(row=3, column=1, **pad)

        tk.Label(self, text="Potvrda lozinke:").grid(row=4, column=0, sticky="e", **pad)
        self.pass_confirm_entry = tk.Entry(self, width=30, show="*")
        self.pass_confirm_entry.grid(row=4, column=1, **pad)

        btn_frame = tk.Frame(self)
        btn_frame.grid(row=5, column=0, columnspan=2, pady=10)
        tk.Button(btn_frame, text="Generiši", command=self._on_confirm).pack(side="left", padx=5)
        tk.Button(btn_frame, text="Otkaži", command=self.destroy).pack(side="left", padx=5)

        self.name_entry.focus_set()
        self.wait_window(self)

    def _on_confirm(self):
        name = self.name_entry.get().strip()
        email = self.email_entry.get().strip()
        key_size = int(self.key_size_var.get())
        passphrase = self.pass_entry.get()
        passphrase_confirm = self.pass_confirm_entry.get()

        if not name or not email:
            messagebox.showerror("Greška", "Ime i email su obavezni.", parent=self)
            return
        if not passphrase:
            messagebox.showerror("Greška", "Lozinka je obavezna.", parent=self)
            return
        if passphrase != passphrase_confirm:
            messagebox.showerror("Greška", "Lozinke se ne poklapaju.", parent=self)
            return

        self.result = (name, email, key_size, passphrase)
        self.destroy()


class KeyManagerFrame(tk.Frame):
    """
    Frame koji prikazuje oba prstena ključeva i nudi akcije nad njima.
    Namenjen je da se ugradi u glavni prozor (npr. kao tab u Notebook-u),
    a takođe radi i kao samostalan prozor za potrebe testiranja.
    """

    def __init__(self, parent):
        super().__init__(parent)
        self.km = KeyRingManager()
        self._build_ui()
        self.refresh()

    def _build_ui(self):
        # --- Prsten javnih ključeva ---
        tk.Label(self, text="Prsten javnih ključeva", font=("Arial", 11, "bold")).pack(anchor="w", padx=8, pady=(8, 0))

        pub_columns = ("key_id", "name", "email", "key_size", "created_at", "type", "status")
        self.public_tree = ttk.Treeview(self, columns=pub_columns, show="headings", height=6)
        headings = {
            "key_id": "Key ID", "name": "Ime", "email": "Email",
            "key_size": "Veličina", "created_at": "Kreiran", "type": "Tip", "status": "Status",
        }
        widths = {"key_id": 140, "name": 120, "email": 160, "key_size": 70, "created_at": 150, "type": 90, "status": 90}
        for col in pub_columns:
            self.public_tree.heading(col, text=headings[col])
            self.public_tree.column(col, width=widths[col], anchor="w")
        self.public_tree.pack(fill="x", padx=8, pady=4)

        pub_btn_frame = tk.Frame(self)
        pub_btn_frame.pack(fill="x", padx=8)
        tk.Button(pub_btn_frame, text="Generiši novi par", command=self.on_generate).pack(side="left", padx=2)
        tk.Button(pub_btn_frame, text="Uvezi javni ključ", command=self.on_import_public).pack(side="left", padx=2)
        tk.Button(pub_btn_frame, text="Uvezi par ključeva", command=self.on_import_pair).pack(side="left", padx=2)
        tk.Button(pub_btn_frame, text="Izvezi javni ključ", command=self.on_export_public).pack(side="left", padx=2)
        tk.Button(pub_btn_frame, text="Obriši ključ", command=self.on_delete).pack(side="left", padx=2)
        tk.Button(pub_btn_frame, text="Označi kao zastareo / aktivan", command=self.on_toggle_expired).pack(side="left", padx=2)

        # --- Prsten privatnih ključeva ---
        tk.Label(self, text="Prsten privatnih ključeva", font=("Arial", 11, "bold")).pack(anchor="w", padx=8, pady=(14, 0))

        priv_columns = ("key_id", "name", "email", "key_size", "created_at")
        self.private_tree = ttk.Treeview(self, columns=priv_columns, show="headings", height=6)
        priv_headings = {
            "key_id": "Key ID", "name": "Ime", "email": "Email",
            "key_size": "Veličina", "created_at": "Kreiran",
        }
        priv_widths = {"key_id": 140, "name": 120, "email": 160, "key_size": 70, "created_at": 150}
        for col in priv_columns:
            self.private_tree.heading(col, text=priv_headings[col])
            self.private_tree.column(col, width=priv_widths[col], anchor="w")
        self.private_tree.pack(fill="x", padx=8, pady=4)

        priv_btn_frame = tk.Frame(self)
        priv_btn_frame.pack(fill="x", padx=8, pady=(0, 8))
        tk.Button(priv_btn_frame, text="Izvezi par ključeva", command=self.on_export_pair).pack(side="left", padx=2)

    # -----------------------------------------------------------
    def refresh(self):
        for row in self.public_tree.get_children():
            self.public_tree.delete(row)
        for entry in self.km.list_public_keys():
            key_type = "Sopstveni" if entry.get("is_own") else "Uvezen (tuđi)"
            status = "ZASTAREO" if entry.get("is_expired") else "Aktivan"
            row_id = self.public_tree.insert("", "end", values=(
                entry["key_id"], entry["name"], entry["email"],
                entry["key_size"], entry["created_at"][:19], key_type, status,
            ))
            if entry.get("is_expired"):
                self.public_tree.item(row_id, tags=("expired",))
        self.public_tree.tag_configure("expired", foreground="#b00020")

        for row in self.private_tree.get_children():
            self.private_tree.delete(row)
        for entry in self.km.list_private_keys():
            self.private_tree.insert("", "end", values=(
                entry["key_id"], entry["name"], entry["email"],
                entry["key_size"], entry["created_at"][:19],
            ))

    def _selected_key_id(self, tree):
        sel = tree.selection()
        if not sel:
            return None
        return tree.item(sel[0], "values")[0]

    # -----------------------------------------------------------
    # Akcije
    # -----------------------------------------------------------
    def on_generate(self):
        dialog = GenerateKeyDialog(self)
        if dialog.result is None:
            return
        name, email, key_size, passphrase = dialog.result
        try:
            key_id = self.km.generate_key_pair(name, email, key_size, passphrase)
            messagebox.showinfo("Uspeh", f"Par ključeva je generisan.\nKey ID: {key_id}")
        except (ValueError, KeyRingError) as e:
            messagebox.showerror("Greška", str(e))
        self.refresh()

    def on_import_public(self):
        path = filedialog.askopenfilename(title="Izaberi .pem fajl sa javnim ključem",
                                           filetypes=[("PEM fajlovi", "*.pem"), ("Svi fajlovi", "*.*")])
        if not path:
            return
        name = simpledialog.askstring("Ime", "Unesi ime vlasnika ključa:", parent=self)
        if name is None:
            return
        email = simpledialog.askstring("Email", "Unesi email vlasnika ključa:", parent=self)
        if email is None:
            return
        try:
            with open(path, "r", encoding="utf-8") as f:
                pem_text = f.read()
            key_id = self.km.import_public_key(pem_text, name, email)
            messagebox.showinfo("Uspeh", f"Javni ključ je uvezen.\nKey ID: {key_id}")
        except (ValueError, KeyRingError) as e:
            messagebox.showerror("Greška", f"Uvoz nije uspeo: {e}")
        self.refresh()

    def on_import_pair(self):
        path = filedialog.askopenfilename(title="Izaberi .pem fajl sa parom ključeva",
                                           filetypes=[("PEM fajlovi", "*.pem"), ("Svi fajlovi", "*.*")])
        if not path:
            return
        passphrase = simpledialog.askstring("Lozinka", "Unesi lozinku privatnog ključa:", parent=self, show="*")
        if passphrase is None:
            return
        name = simpledialog.askstring("Ime", "Unesi ime vlasnika ključa:", parent=self)
        if name is None:
            return
        email = simpledialog.askstring("Email", "Unesi email vlasnika ključa:", parent=self)
        if email is None:
            return
        try:
            with open(path, "r", encoding="utf-8") as f:
                pem_text = f.read()
            key_id = self.km.import_key_pair(pem_text, passphrase, name, email)
            messagebox.showinfo("Uspeh", f"Par ključeva je uvezen.\nKey ID: {key_id}")
        except WrongPassphraseError as e:
            messagebox.showerror("Greška", str(e))
        except (ValueError, KeyRingError) as e:
            messagebox.showerror("Greška", f"Uvoz nije uspeo: {e}")
        self.refresh()

    def on_export_public(self):
        key_id = self._selected_key_id(self.public_tree)
        if key_id is None:
            messagebox.showwarning("Napomena", "Prvo izaberi ključ iz prstena javnih ključeva.")
            return
        path = filedialog.asksaveasfilename(title="Sačuvaj javni ključ kao", defaultextension=".pem",
                                             filetypes=[("PEM fajlovi", "*.pem")])
        if not path:
            return
        try:
            self.km.export_public_key(key_id, path)
            messagebox.showinfo("Uspeh", f"Javni ključ sačuvan u:\n{path}")
        except KeyRingError as e:
            messagebox.showerror("Greška", str(e))

    def on_export_pair(self):
        key_id = self._selected_key_id(self.private_tree)
        if key_id is None:
            messagebox.showwarning("Napomena", "Prvo izaberi ključ iz prstena privatnih ključeva.")
            return
        path = filedialog.asksaveasfilename(title="Sačuvaj par ključeva kao", defaultextension=".pem",
                                             filetypes=[("PEM fajlovi", "*.pem")])
        if not path:
            return
        try:
            self.km.export_key_pair(key_id, path)
            messagebox.showinfo("Uspeh", f"Par ključeva (enkriptovan) sačuvan u:\n{path}")
        except KeyRingError as e:
            messagebox.showerror("Greška", str(e))

    def on_delete(self):
        key_id = self._selected_key_id(self.public_tree)
        if key_id is None:
            messagebox.showwarning("Napomena", "Prvo izaberi ključ iz prstena javnih ključeva.")
            return
        if not messagebox.askyesno("Potvrda", f"Obrisati ključ {key_id} (i javni i privatni deo, ako postoji)?"):
            return
        self.km.delete_key(key_id, delete_private=True, delete_public=True)
        self.refresh()

    def on_toggle_expired(self):
        key_id = self._selected_key_id(self.public_tree)
        if key_id is None:
            messagebox.showwarning("Napomena", "Prvo izaberi ključ iz prstena javnih ključeva.")
            return
        currently_expired = self.km.is_key_expired(key_id)
        new_state = not currently_expired
        action_text = "označiti kao ZASTAREO (neće više moći da se koristi za novu enkripciju)" \
            if new_state else "vratiti u AKTIVNO stanje"
        if not messagebox.askyesno("Potvrda", f"Da li želiš da ključ {key_id} {action_text}?"):
            return
        try:
            self.km.set_key_expired(key_id, expired=new_state)
        except KeyRingError as e:
            messagebox.showerror("Greška", str(e))
            return
        self.refresh()


if __name__ == "__main__":
    root = tk.Tk()
    root.title("PGP aplikacija — upravljanje ključevima (test Korak 2)")
    root.geometry("760x520")
    frame = KeyManagerFrame(root)
    frame.pack(fill="both", expand=True)
    root.mainloop()
