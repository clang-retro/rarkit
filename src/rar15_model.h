/*
 * rarkit - the adaptive model of RAR 1.5 compression (internal).
 *
 * RAR 1.5 has no stored Huffman tables. It uses fixed prefix codes, and
 * adaptive lists that move often used bytes and distances to shorter
 * codes. Running averages select the code tables. The decoder
 * (codec_rar15.c) and the encoder (pack_rar15.c) change this model in the
 * same way for each item, so they use the one copy here.
 *
 * This model was written from the AI assistant's own knowledge of the
 * format. It is not clean-room work: see docs/clean-room.md and the "A"
 * rows in docs/format-sources.md.
 *
 * SPDX-License-Identifier: MIT
 */
#ifndef RARKIT_RAR15_MODEL_H
#define RARKIT_RAR15_MODEL_H

#include <stdint.h>

/*
 * A fixed prefix code. dec[] holds the first left-aligned 16-bit value of
 * each longer code length, pos[] the first symbol of each code length.
 */
typedef struct r15_code {
    unsigned start;          /* shortest code length */
    uint16_t dec[11];
    uint8_t  pos[13];
} r15_code;

/* The fixed codes: lengths (L1, L2) and list places (HF0 to HF4). */
extern const r15_code r15_L1, r15_L2;
extern const r15_code r15_HF0, r15_HF1, r15_HF2, r15_HF3, r15_HF4;

/*
 * Decode a fixed code from a left-aligned 16-bit value.
 *   c     - the code.
 *   bits  - the next 16 bits of the stream.
 *   nbits - receives the code length.
 * Returns the symbol, 0 to 256.
 */
unsigned r15_decode(const r15_code *c, unsigned bits, unsigned *nbits);

/*
 * The code of a short match (flags "00"): 15 entries, each a prefix of
 * up to 8 bits. Entry var has buf60 + 3 bits, not lens[var].
 */
typedef struct r15_short_code {
    const uint8_t *lens;
    const uint8_t *xors;     /* the bits, left-aligned in a byte */
    unsigned       var;
} r15_short_code;

/* Entries of the short match code. */
enum {
    R15_SHORT_LAST = 9,      /* repeat the last match */
    R15_SHORT_REP0 = 10,     /* 10 to 13: one of the last 4 distances */
    R15_SHORT_FAR  = 14,     /* long length, 15-bit distance + 0x8000 */
    R15_SHORT_CODES = 15
};

/* The state of the model. It continues from file to file when solid. */
typedef struct r15_model {
    uint16_t  chset[256], chset_a[256], chset_b[256], chset_c[256];
    uint8_t   ntopl[256], ntopl_b[256], ntopl_c[256];
    uint32_t  old_dist[4];
    unsigned  old_dist_ptr;
    uint32_t  last_dist;
    unsigned  last_len;

    /* Running averages and counters. */
    unsigned  avr_plc, avr_plc_b, avr_ln1, avr_ln2, avr_ln3;
    unsigned  num_huf, buf60, max_dist3, nhfb, nlzb;
    unsigned  flag_buf, l_count, st_mode;
    int       flags_cnt;
} r15_model;

/* Start the model for the first file. */
void r15_init(r15_model *m);

/* Reset the values that start again for each file, also when solid. */
void r15_start_file(r15_model *m);

/*
 * Take a flags byte from its list place.
 *   m     - the model.
 *   place - the decoded place, 0 to 255.
 *   moved - receives the other place that changed, or NULL.
 * Returns the flags byte. It is also in m->flag_buf.
 */
unsigned r15_take_flags(r15_model *m, unsigned place, unsigned *moved);

/* Return the code of a literal place: it follows the literal average. */
const r15_code *r15_literal_code(const r15_model *m);

/*
 * Count a literal outside run mode. After 16 literals in a row, at the
 * end of a flags byte, run mode starts.
 */
void r15_count_literal(r15_model *m);

/*
 * Take a literal from its list place, and update the averages.
 *   m     - the model.
 *   place - the place, 0 to 255.
 *   moved - receives the other place that changed, or NULL.
 * Returns the byte.
 */
uint8_t r15_take_literal(r15_model *m, unsigned place, unsigned *moved);

/* Return the code of a short match: it follows the length average. */
r15_short_code r15_short_code_of(const r15_model *m);

/*
 * Take the distance of a short match of entry len (0 to 8) from its list
 * place, and update the length average.
 *   moved - receives the other place that changed, or NULL.
 * Returns the distance, 1 to 256.
 */
uint32_t r15_take_short_dist(r15_model *m, unsigned len, unsigned place,
                             unsigned *moved);

/* Return the length that the decoder adds to a repeat at dist. */
unsigned r15_rep_bonus(const r15_model *m, uint32_t dist);

/* Start a long match: update the counters that select the item kinds. */
void r15_long_start(r15_model *m);

/*
 * Return the code of a long match length: r15_L2, r15_L1, or NULL for
 * the plain code (up to 7 zero bits and a 1, or 8 zero bits and the
 * length in the next 8 bits).
 */
const r15_code *r15_long_len_code(const r15_model *m);

/* Return the code of the place of a long distance. */
const r15_code *r15_long_place_code(const r15_model *m);

/*
 * Take the high bits of a long distance from its list place. Also updates
 * the length and place averages.
 *   m     - the model.
 *   code  - the length code, before the bonus.
 *   place - the place, 0 to 255.
 *   moved - receives the other place that changed, or NULL.
 * Returns the high 8 bits of the 15-bit distance.
 */
unsigned r15_take_long_high(r15_model *m, unsigned code, unsigned place,
                            unsigned *moved);

/*
 * End a long match: add the length bonus and update the distance
 * statistics.
 *   m        - the model.
 *   code     - the length code.
 *   dist     - the distance.
 *   old_avr2 - the length average before r15_take_long_high.
 * Returns the match length.
 */
unsigned r15_long_finish(r15_model *m, unsigned code, uint32_t dist,
                         unsigned old_avr2);

/* Return the long length bonus at dist, before r15_long_finish. */
unsigned r15_long_bonus(const r15_model *m, uint32_t dist);

/* Remember a match as the newest one. */
void r15_new_match(r15_model *m, uint32_t dist, unsigned len);

#endif
