/*
 * rarkit - PPMd variant H decoder with the RAR range coder (internal).
 *
 * RAR 2.9 and 3.x can code a block of the data with PPM (prediction by
 * partial matching) in place of LZ. The model is PPMd variant H by
 * Dmitry Shkarin. RAR uses its own range coder for it.
 *
 * The model memory is one heap of 12-byte units. Contexts, symbol
 * statistics and the text area are inside the heap, and links between
 * them are 32-bit offsets. When the heap is full, the model starts again.
 * A decoder must use the same heap layout as the encoder, because that
 * decides when the model starts again.
 *
 * Source: the AI assistant's own knowledge (source "A" in
 * docs/format-sources.md). This is not clean-room work.
 *
 * SPDX-License-Identifier: MIT
 */
#ifndef RARKIT_PPMD_H_H
#define RARKIT_PPMD_H_H

#include <stdint.h>

/* Gives the next byte of packed data. Returns 0 after the end. */
typedef unsigned (*ppmd_byte_fn)(void *ctx);

typedef struct ppmd_h ppmd_h;

/* Make a decoder with no model memory. Returns NULL if out of memory. */
ppmd_h *ppmd_h_new(void);

/* Free a decoder. p can be NULL. */
void ppmd_h_free(ppmd_h *p);

/*
 * Start a block: read the block parameters and start the range coder.
 *   p       - the decoder.
 *   get     - gives the packed bytes, starting at the parameter byte.
 *   get_ctx - context for get.
 *   esc     - the escape byte. Changed if the block gives a new one.
 * Returns 0 on success, -1 for bad data, -2 if out of memory.
 */
int ppmd_h_start_block(ppmd_h *p, ppmd_byte_fn get, void *get_ctx,
                       unsigned *esc);

/*
 * Change the byte source without other changes. A solid archive
 * continues the range coder in the packed data of the next file.
 */
void ppmd_h_set_input(ppmd_h *p, ppmd_byte_fn get, void *get_ctx);

/* Decode one byte. Returns 0 to 255, or -1 for bad data. */
int ppmd_h_decode(ppmd_h *p);

#endif
