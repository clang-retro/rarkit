/*
 * rarkit - archive format interface (internal).
 *
 * The common reader and writer (reader.c, writer.c) do the work that is
 * the same for each format: signature search, data copy, checksums and
 * codec lookup. A format module (rar4.c, rar5.c) only reads and writes
 * its header blocks.
 *
 * SPDX-License-Identifier: MIT
 */
#ifndef RARKIT_FORMAT_H
#define RARKIT_FORMAT_H

#include "rarkit/rarkit.h"

typedef struct rk_format_ops {
    rk_format   format;
    const char *name;

    /* Signature bytes. */
    const unsigned char *sig;
    size_t               sig_len;

    /*
     * Read the main archive header at r->next_block, and move
     * r->next_block to the block after it.
     */
    rk_status (*read_main)(rk_reader *r);

    /*
     * Read blocks from r->next_block until a file entry is found.
     * Fill e, and set e->data_offset. Move r->next_block past the data.
     * Return RK_EOF at the end of the archive.
     */
    rk_status (*read_entry)(rk_reader *r, rk_entry *e);

    /*
     * Check that the writer can store this hash. Then write the
     * signature and the main archive header.
     */
    rk_status (*write_main)(rk_writer *w);

    /*
     * Write the header of one entry. For the same entry sizes and name,
     * each call must write the same number of bytes, because the writer
     * writes the header again after the data with the final checksums.
     */
    rk_status (*write_entry)(rk_writer *w, const rk_entry *e);

    /* Write the end of the archive, if the format has one. */
    rk_status (*write_end)(rk_writer *w);

    /* Nonzero if the signature is valid only at the start of the file:
       it is short, so it can also be in the code of an SFX program. */
    int at_start_only;
} rk_format_ops;

extern const rk_format_ops rk_rar13_ops;
extern const rk_format_ops rk_rar4_ops;
extern const rk_format_ops rk_rar5_ops;

/*
 * Write a whole buffer.
 * Returns RK_OK or RK_E_IO.
 */
rk_status rk_write_all(FILE *fp, const void *data, size_t len);

#endif
