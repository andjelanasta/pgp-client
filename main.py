"""
main.py

Glavna, jedinstvena ulazna tačka PGP aplikacije. Spaja sva tri ekrana
(upravljanje ključevima, slanje poruke, prijem poruke) u jedan prozor
sa tabovima (ttk.Notebook).

Pokretanje (iz root foldera projekta, tamo gde je i storage/):

    python main.py
"""

import tkinter as tk
from tkinter import ttk

from gui.key_manager_gui import KeyManagerFrame
from gui.send_message_gui import SendMessageFrame
from gui.receive_message_gui import ReceiveMessageFrame


class PGPApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("PGP aplikacija za zaštitu elektronske pošte")
        self.geometry("780x760")

        notebook = ttk.Notebook(self)
        notebook.pack(fill="both", expand=True)

        self.keys_tab = KeyManagerFrame(notebook)
        self.send_tab = SendMessageFrame(notebook)
        self.receive_tab = ReceiveMessageFrame(notebook)

        notebook.add(self.keys_tab, text="Ključevi")
        notebook.add(self.send_tab, text="Pošalji poruku")
        notebook.add(self.receive_tab, text="Primi poruku")

        # Kada korisnik generiše/uveze/obriše ključ u prvom tabu, dropdown
        # liste u tabu za slanje treba da se osveže - najjednostavniji i
        # najpouzdaniji pristup je da ih osvežimo svaki put kad se pređe
        # na taj tab (umesto da tab-ovi drže referencu jedan na drugi).
        notebook.bind("<<NotebookTabChanged>>", self._on_tab_changed)
        self._notebook = notebook

    def _on_tab_changed(self, event):
        current = self._notebook.select()
        widget = self.nametowidget(current)
        if widget is self.send_tab:
            self.send_tab.refresh_key_lists()
        elif widget is self.keys_tab:
            self.keys_tab.refresh()


if __name__ == "__main__":
    app = PGPApp()
    app.lift()
    app.attributes("-topmost", True)
    app.after(300, lambda: app.attributes("-topmost", False))
    app.mainloop()
