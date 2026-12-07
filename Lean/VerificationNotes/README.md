# FrodoKEM statement highlights and theorem matrix

The [annotated paper](../FrodoKEM-annotated-claims.pdf) opens its verification notes with a color key and the [Theorems 1 and 2 matrix](../FrodoKEM-annotated-claims.pdf#page=56). The matrix compares printed Figure 5 and the GHS25 key-tagged modification for one user/one target, one user/many targets, and many users/many targets. It distinguishes whole-game reductions from the tagged adaptive CCA first-hit bound, which still uses the secret decoder.

Edit `theorem-matrix.json` for the matrix and `main-claims.json` or `appendix-claims.json` for statement notes. Each marked range names a note and a position on a journal page in points. The note bodies and matrix cells use LaTeX; `notes.tex` is the generated standalone LaTeX source. The PDF builder lays out the same material in Typst, with Pandoc converting the prose and math.

## Rebuild

Install Python 3.11+ and `PyMuPDF==2.2`, `Pillow==13.0.0`, `pypandoc_binary==1.17`, and `typst==0.15.2`. From this directory, with no further inputs to fetch:

```sh
python build_highlights.py --paper publication-body.pdf \
  --claims main-claims.json appendix-claims.json \
  --work build --output FrodoKEM-statement-review.pdf
```

If the Linux wheel fails to import with the missing symbol `fz_pclm_write_options_usage`, preload that same wheel's bundled `libmupdf.so.28.6` using `LD_PRELOAD` for the build command only. The PDF checks were run with the pinned packages above.

`publication-body.pdf` contains the 54 journal pages before annotation (DOI [10.62056/ayivom2hd](https://doi.org/10.62056/ayivom2hd)). Its SHA-256 is `be75280ed25ed38a4bf5dd5c53df30faf805258232b84c4e44884a5c93b7f9e8`. This packaged copy was recovered by intersecting the article content streams of the original attached edition and the previously audited statement-highlighted edition. It preserves the journal's content streams, words, original links, and outline destinations; its PDF container is not byte-identical to the publisher download. The builder also accepts the exact publisher PDF, or can repeat recovery given the two pinned annotated editions.

The rebuild checks the original article content streams, positioned text, links, outline, and pixels outside the shaded regions. It also checks the linked notes and the single-page matrix. `audit.json` records the checks and the final PDF checksum. The archived Lean source and audit entry points are separate from this formatting toolchain.

The article is © the authors (2025), CC BY 4.0. The highlights and notes are independent of the authors.
