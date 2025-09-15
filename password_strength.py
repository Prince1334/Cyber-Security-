import tkinter as tk
from tkinter import ttk
import re
import nltk
from nltk.corpus import words
from tkinter import simpledialog, messagebox

# Download required NLTK data (only needs to be done once)
try:
    words.words()
except LookupError:
    nltk.download('words')

class PasswordChecker:
    def __init__(self, master):
        self.master = master
        master.title("Password Strength Checker")

        self.label = ttk.Label(master, text="Enter Password:")
        self.label.grid(row=0, column=0, padx=10, pady=10, sticky=tk.W)

        self.password_entry = ttk.Entry(master, show="*")  # Show asterisks for password
        self.password_entry.grid(row=0, column=1, padx=10, pady=10, sticky=tk.E)
        self.password_entry.bind("<KeyRelease>", self.check_password) # Check on every key release

        self.strength_label = ttk.Label(master, text="Strength: N/A")
        self.strength_label.grid(row=1, column=0, columnspan=2, padx=10, pady=5, sticky=tk.W)

        self.suggestions_label = ttk.Label(master, text="Suggestions:")
        self.suggestions_label.grid(row=2, column=0, padx=10, pady=5, sticky=tk.W)

        self.suggestions_text = tk.Text(master, height=5, width=40, wrap=tk.WORD)
        self.suggestions_text.grid(row=3, column=0, columnspan=2, padx=10, pady=5, sticky=tk.W + tk.E)
        self.suggestions_text.config(state=tk.DISABLED)  # Make it read-only

        self.word_list = set(words.words()) # Load word list for dictionary check

        self.load_words_button = ttk.Button(master, text="Load Custom Words", command=self.load_custom_words)
        self.load_words_button.grid(row=4, column=0, columnspan=2, padx=10, pady=5)


    def load_custom_words(self):
        """
        Allows the user to input a comma-separated list of words to add to the dictionary.
        """
        custom_words_string = simpledialog.askstring("Custom Words", "Enter comma-separated words:")
        if custom_words_string:
            custom_words = [word.strip().lower() for word in custom_words_string.split(",")]
            self.word_list.update(custom_words)
            messagebox.showinfo("Success", "Custom words loaded successfully!")


    def check_password(self, event=None):
        password = self.password_entry.get()
        strength, suggestions = self.analyze_password(password)

        self.strength_label.config(text=f"Strength: {strength}")

        self.suggestions_text.config(state=tk.NORMAL)  # Enable editing
        self.suggestions_text.delete("1.0", tk.END)  # Clear previous suggestions
        for suggestion in suggestions:
            self.suggestions_text.insert(tk.END, suggestion + "\n")
        self.suggestions_text.config(state=tk.DISABLED)  # Disable editing

    def analyze_password(self, password):
        strength = "Weak"
        suggestions = []

        length = len(password)
        has_uppercase = bool(re.search(r"[A-Z]", password))
        has_lowercase = bool(re.search(r"[a-z]", password))
        has_digit = bool(re.search(r"\d", password))
        has_special = bool(re.search(r"[^a-zA-Z0-9\s]", password))  # Matches any non-alphanumeric, non-whitespace character
        is_dictionary_word = password.lower() in self.word_list

        if length < 8:
            suggestions.append("Password should be at least 8 characters long.")
        if not has_uppercase:
            suggestions.append("Password should contain at least one uppercase letter.")
        if not has_lowercase:
            suggestions.append("Password should contain at least one lowercase letter.")
        if not has_digit:
            suggestions.append("Password should contain at least one digit.")
        if not has_special:
            suggestions.append("Password should contain at least one special character.")
        if is_dictionary_word:
            suggestions.append("Password should not be a common dictionary word.")

        if length >= 12 and has_uppercase and has_lowercase and has_digit and has_special and not is_dictionary_word:
            strength = "Strong"
        elif length >= 8 and sum([has_uppercase, has_lowercase, has_digit, has_special]) >= 3 and not is_dictionary_word:
            strength = "Moderate"
        else:
            strength = "Weak"

        if strength == "Weak":
            suggestions.append("Consider using a password manager to generate a strong password.")
            suggestions.append("Try a passphrase (a sentence that's easy to remember but hard to guess).")


        return strength, suggestions


root = tk.Tk()
checker = PasswordChecker(root)
root.mainloop()
