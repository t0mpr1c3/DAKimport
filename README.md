# DAKimport

This is a small Python3 module to import [Designaknit](https://softbyte.co.uk/)
`.stp` and `.pat` knitting pattern files as images. The code to convert `.stp` files
was originally written in Java by Guntram Blohm in response to a stackexchange question
(https://reverseengineering.stackexchange.com/questions/12235/reading-stp-designaknit-stitch-pattern-files-ii/12239#12239).

As `.stp` files are somewhat encrypted, it's not easily possible to read or convert them
to anything else. The original intention of this software was to show how to read and
decrypt those files. The older `.pat` file format is similar but without any encryption.

The program reads two kinds of data from the files:

* color pattern
* color palette

With careful examintion of a very large number of stp and pat files we have added:

* stitch pattern
* stitch types


There is now a single primary public method:
 * `read_pat_file` which takes a pat or stp file and returns an image
 * `parse_pat_file` can be used if the file is already loaded into a bytearray

Saving the image is handled by:
 * newimage.save_indexed_png("foo.png", palette_mode="minimal", top_down=True)
 * where "minimal" packs the colors into the smallest Indexed color png file
 * and "original" uses the 71 DAK entry palette and maintains the indexing.

Python code (included in __main__) shows how to use it.

``` python
newimage = read_pat_file(path="./testdata/072.pat")
# newimage = read_pat_file(path="./testdata/Synthetic.stp")
print(newimage)
print("width, height:", newimage.width, newimage.height)
print("color indices:",newimage.used_colors())
for line in newimage.color_pattern:
	print(line)
for y,row in enumerate(newimage.stitch_cells()):
	line = f"{y}: "
	for cell in row:
		line+= f"{cell.display_name} "
	print(line)
# print(newimage.stitch_cells())
print(newimage.stitch_cells()[0][0], newimage.stitch_cells()[0][0].display_name)
newimage.save_indexed_png("foo.png", palette_mode="minimal", top_down=True)  # "original" = 71 entries
```