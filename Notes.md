### Notes on existing DAKimport.py

The existing version works capably for pat files and less well for stp files.
During investigation the following required changes were found:
The end result is a bit of a complete rewrite but attempting to use the same code organisation.


1. **Pattern Dimensions (0x03/0x05 vs. 0x07/0x09)**

   - \_\_check\_dims reads width and height from 0x03 and 0x05 (stitchmem and rowmem—allocated memory fields that DesignaKnit zeroes on load) instead of 0x07 and 0x09 (patternstitches and patternrows).

2. **Stitch Palette Misinterpreted as a 4-Byte Lookup Table (\_\_read\_stitches)**

   - Presence is checked with SPflags != 0 (buf\[pos + 1\] != 0) instead of SPchar != 0, skipping valid stitches whose flags byte is 0.

   - j = SPchar was used to index back into the same 96-byte stitch palette at 4 \* j (buf\[4 \* j : 4 \* j + 4\]). Each entry is simply 2 bytes: (SPchar, SPflags)
      So the 4-byte sub-record does not exist—and for ASCII symbols like ' ' (0x20, 4 \* 32 = 128), reads past the 96-byte stitch palette into the colour changer / notes data..

   - Relatedly, im2stp() writes Knit (0x20) and Purl (0x2E) with SPflags = 0, which unfortunately the \_\_read\_stitches would skip.

3. **Signedness & Arithmetic Errors in Key Derivation (\_\_calc\_key)**

   - PatternCollectionNumber (0x39) and RandomNum (0x3D) are read as **unsigned** (getDWordAt / getWordAt) but are really **signed** int32 / int16, breaking decryption whenever RandomNum (or the collection number) is negative.

   - salt2 is computed as int((DesignerNum & 0xFFFF) \> 0) but is really min(1, DesignerNum & 0xFFF).

   - key2 % (i + 1) uses Python's floored modulo instead of truncating toward zero when key2 \< 0.

   - getStringAt decodes seed strings as UTF-8 instead of raw bytes / Windows-1252 (cp1252), and does not have length caps against fixed-size fields.

4. **Color Palette & color\_gap**

   - \_\_read\_colors slices 26 bytes (0x1A) instead of 25 (0x19).

   - color\_gap = 13 assumes color slots below 13 "don't work"; but in .stp, user yarn slots are 0x20–0x3C (32–60, matching ' '..'\<'), while lower indices are reserved system/display slots.
     im2stp() writes color + 13 into PosnInWbox (valid yarn-box positions are 1–48) and leaves symbol at 0.

5. **Header Field Mislabeling in im2stp()**

   - header\[0x39\] = 0x7B is commented as \# version, but 0x39 is the 4-byte int32 PatternCollectionNumber (123) used in key derivation.

   - header\[0xEE\] = 0x02 is commented as \# colour changer off, but a non-zero at 0xEE (StpUseChanger) means the colour changer is on (0 is off).

6. **Trailing Structured Sections Interpreted as Arbitrary "Padding"**

   - im2stp() appends bytes(1024) with a note that trailing zeros are arbitrary padding (and to add more on a range error).
     Those bytes are actually the **Colour Changer table** (height \* 6 bytes) followed by the **u16 note count** (0..10), cables,
	 and stitch definitions  Which means 1,024 zero bytes silently breaks once height \* 6 + 2 \> 1024 (height \> 170).

7. **Block Chain, RLE, and Cable Interpretations**

   - **RLE flag threshold**: \_\_decode\_blocks tests symbol & 0x80 instead of symbol \>= 0x7F (so 0x7F is treated as literal 127 instead of a run count of 127), and \_\_decode\_blocks omits return output so color\_pattern/stitch\_pattern become None.

   - **RLE encoder (rle)**: advances i twice on run boundaries (dropping bytes) and emits raw bytes \>= 0x80 without a 0x81 repeat prefix.

   - **Block reassembly (deobfuscate)**: loops for i in range(len(color\_blocks)) when serializing stitch\_blocks, corrupting or raising IndexError when the two chains have different block counts.

   - **Cables in stitch\_pattern**: assumes every cell in stitch\_pattern is a direct 1-based stitch index, however  the 0x40 cable bit flag and multi-cell 12-bit cable ID encoding.

