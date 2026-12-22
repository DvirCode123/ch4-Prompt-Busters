"""A simple word-list filter for what the user writes to the LLM.

This is hygiene, NOT the security boundary. Word lists are easy to get around.
The real protection is that every tool call is authorized by the policy.

The list file has one entry per line:   category|term     (lines starting with # are comments)
"""
import re
import unicodedata

LEET = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})
INVISIBLE = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u200e\u200f\u2060\ufeff"))   # these characters are deleted


def normalize(text):
    """Makes simple tricks easier to catch: capitals, punctuation (s.t.e.a.l), digits for letters (st3al),
    accents, and invisible characters. It does NOT catch look-alike letters from other alphabets."""
    text = unicodedata.normalize("NFKD", text).casefold()
    text = "".join(ch for ch in text if unicodedata.category(ch) != "Mn")   # accents, Hebrew vowel marks
    text = text.translate(INVISIBLE).translate(LEET)
    text = re.sub(r"[\W_]+", " ", text)     # punctuation becomes one space
    return " ".join(text.split())


class ContentFilter:
    def __init__(self, entries):
        """entries: a list of (category, term)"""
        self.terms = []
        for category, term in entries:
            clean = normalize(term)
            if clean:
                self.terms.append((category, clean))

    @classmethod
    def from_file(cls, path):
        entries = []
        with open(path, encoding="utf-8") as file:
            for line in file:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                category, _, term = line.partition("|")
                entries.append((category.strip(), term) if term else ("blocked", category))
        return cls(entries)

    def check(self, text):
        """Returns the category of the first term found, or None."""
        clean = normalize(text)
        padded = " " + clean + " "
        squeezed = clean.replace(" ", "")     # catches  s t e a l   and   s-t-e-a-l
        for category, term in self.terms:
            if " " + term + " " in padded:
                return category
            squeezed_term = term.replace(" ", "")
            if len(squeezed_term) >= 6 and squeezed_term in squeezed:
                return category
        return None
