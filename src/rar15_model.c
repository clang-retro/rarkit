/*
 * rarkit - the adaptive model of RAR 1.5 compression.
 *
 * See rar15_model.h. Not clean-room work: see docs/clean-room.md.
 *
 * SPDX-License-Identifier: MIT
 */
#include "rar15_model.h"

#include <string.h>

const r15_code r15_L1 = { 2,
    { 0x8000, 0xA000, 0xC000, 0xD000, 0xE000, 0xEA00, 0xEE00, 0xF000,
      0xF200, 0xF200, 0xFFFF },
    { 0, 0, 0, 2, 3, 5, 7, 11, 16, 20, 24, 32, 32 } };
const r15_code r15_L2 = { 3,
    { 0xA000, 0xC000, 0xD000, 0xE000, 0xEA00, 0xEE00, 0xF000, 0xF200,
      0xF240, 0xFFFF },
    { 0, 0, 0, 0, 5, 7, 9, 13, 18, 22, 26, 34, 36 } };
const r15_code r15_HF0 = { 4,
    { 0x8000, 0xC000, 0xE000, 0xF200, 0xF200, 0xF200, 0xF200, 0xF200,
      0xFFFF },
    { 0, 0, 0, 0, 0, 8, 16, 24, 33, 33, 33, 33, 33 } };
const r15_code r15_HF1 = { 5,
    { 0x2000, 0xC000, 0xE000, 0xF000, 0xF200, 0xF200, 0xF7E0, 0xFFFF },
    { 0, 0, 0, 0, 0, 0, 4, 44, 60, 76, 80, 80, 127 } };
const r15_code r15_HF2 = { 5,
    { 0x1000, 0x2400, 0x8000, 0xC000, 0xFA00, 0xFFFF, 0xFFFF, 0xFFFF },
    { 0, 0, 0, 0, 0, 0, 2, 7, 53, 117, 233, 0, 0 } };
const r15_code r15_HF3 = { 6,
    { 0x0800, 0x2400, 0xEE00, 0xFE80, 0xFFFF, 0xFFFF, 0xFFFF },
    { 0, 0, 0, 0, 0, 0, 0, 2, 16, 218, 251, 0, 0 } };
const r15_code r15_HF4 = { 8,
    { 0xFF00, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF },
    { 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 0, 0, 0 } };

unsigned r15_decode(const r15_code *c, unsigned bits, unsigned *nbits)
{
    unsigned num = bits & 0xFFF0, i, n = c->start;
    for (i = 0; c->dec[i] <= num; i++)
        n++;
    *nbits = n;
    return ((num - (i ? c->dec[i - 1] : 0)) >> (16 - n)) + c->pos[n];
}

/*
 * Give each list entry a new low byte (a counter), and set the start
 * positions of the 7 groups of 32 entries.
 */
static void corr_huff(uint16_t *set, uint8_t *ntopl)
{
    int i, j;
    for (i = 7; i >= 0; i--)
        for (j = 0; j < 32; j++, set++)
            *set = (uint16_t)((*set & ~0xFF) | i);
    memset(ntopl, 0, 256);
    for (i = 6; i >= 0; i--)
        ntopl[i] = (uint8_t)((7 - i) * 32);
}

/*
 * Move a list entry up after it was used: its counter goes up, and it
 * changes places with the first entry of its counter group.
 *   set   - the list.
 *   ntopl - the next place of each counter value.
 *   place - the entry that was used.
 *   limit - the largest counter value. A larger value, or a counter
 *           that wraps to 0, starts all counters again.
 *   moved - receives the other place, or NULL.
 * Returns the entry, with its new counter.
 */
static unsigned move_up(uint16_t *set, uint8_t *ntopl, unsigned place,
                        unsigned limit, unsigned *moved)
{
    unsigned cur, new_place;
    for (;;) {
        cur = set[place];
        new_place = ntopl[cur++ & 0xFF]++;
        if ((cur & 0xFF) == 0 || (cur & 0xFF) > limit)
            corr_huff(set, ntopl);
        else
            break;
    }
    set[place] = set[new_place];
    set[new_place] = (uint16_t)cur;
    if (moved)
        *moved = new_place;
    return cur;
}

void r15_init(r15_model *m)
{
    unsigned i;
    memset(m, 0, sizeof *m);
    for (i = 0; i < 256; i++) {
        m->chset[i] = m->chset_b[i] = (uint16_t)(i << 8);
        m->chset_a[i] = (uint16_t)i;
        m->chset_c[i] = (uint16_t)(((~i + 1) & 0xFF) << 8);
    }
    corr_huff(m->chset_b, m->ntopl_b);
    m->avr_plc = 0x3500;
    m->max_dist3 = 0x2001;
    m->nhfb = m->nlzb = 0x80;
}

void r15_start_file(r15_model *m)
{
    m->flags_cnt = 0;
    m->flag_buf = 0;
    m->st_mode = 0;
    m->l_count = 0;
}

unsigned r15_take_flags(r15_model *m, unsigned place, unsigned *moved)
{
    unsigned v = move_up(m->chset_c, m->ntopl_c, place, 0xFF, moved);
    m->flag_buf = v >> 8;
    return m->flag_buf;
}

const r15_code *r15_literal_code(const r15_model *m)
{
    if (m->avr_plc > 0x75FF)
        return &r15_HF4;
    if (m->avr_plc > 0x5DFF)
        return &r15_HF3;
    if (m->avr_plc > 0x35FF)
        return &r15_HF2;
    if (m->avr_plc > 0x0DFF)
        return &r15_HF1;
    return &r15_HF0;
}

void r15_count_literal(r15_model *m)
{
    if (m->num_huf++ >= 16 && m->flags_cnt == 0)
        m->st_mode = 1;
}

uint8_t r15_take_literal(r15_model *m, unsigned place, unsigned *moved)
{
    uint8_t byte = (uint8_t)(m->chset[place] >> 8);
    m->avr_plc += place;
    m->avr_plc -= m->avr_plc >> 8;
    m->nhfb += 16;
    if (m->nhfb > 0xFF) {
        m->nhfb = 0x90;
        m->nlzb >>= 1;
    }
    move_up(m->chset, m->ntopl, place, 0xA1, moved);
    return byte;
}

r15_short_code r15_short_code_of(const r15_model *m)
{
    static const uint8_t len1[16] = { 1, 3, 4, 4, 5, 6, 7, 8, 8, 4, 4, 5, 6, 6, 4, 0 };
    static const uint8_t xor1[16] = { 0, 0xA0, 0xD0, 0xE0, 0xF0, 0xF8, 0xFC, 0xFE,
                                      0xFF, 0xC0, 0x80, 0x90, 0x98, 0x9C, 0xB0, 0 };
    static const uint8_t len2[16] = { 2, 3, 3, 3, 4, 4, 5, 6, 6, 4, 4, 5, 6, 6, 4, 0 };
    static const uint8_t xor2[16] = { 0, 0x40, 0x60, 0xA0, 0xD0, 0xE0, 0xF0, 0xF8,
                                      0xFC, 0xC0, 0x80, 0x90, 0x98, 0x9C, 0xB0, 0 };
    r15_short_code c;
    if (m->avr_ln1 < 37) {
        c.lens = len1;
        c.xors = xor1;
        c.var = 1;
    } else {
        c.lens = len2;
        c.xors = xor2;
        c.var = 3;
    }
    return c;
}

uint32_t r15_take_short_dist(r15_model *m, unsigned len, unsigned place,
                             unsigned *moved)
{
    uint32_t dist = m->chset_a[place];
    m->avr_ln1 += len;
    m->avr_ln1 -= m->avr_ln1 >> 4;
    if (place > 0) {
        /* Move the distance one place to the front. */
        m->chset_a[place] = m->chset_a[place - 1];
        m->chset_a[place - 1] = (uint16_t)dist;
    }
    if (moved)
        *moved = place > 0 ? place - 1 : 0;
    return dist + 1;
}

unsigned r15_rep_bonus(const r15_model *m, uint32_t dist)
{
    return (dist > 256) + (dist >= m->max_dist3);
}

void r15_long_start(r15_model *m)
{
    m->num_huf = 0;
    m->nlzb += 16;
    if (m->nlzb > 0xFF) {
        m->nlzb = 0x90;
        m->nhfb >>= 1;
    }
}

const r15_code *r15_long_len_code(const r15_model *m)
{
    if (m->avr_ln2 >= 122)
        return &r15_L2;
    if (m->avr_ln2 >= 64)
        return &r15_L1;
    return NULL;
}

const r15_code *r15_long_place_code(const r15_model *m)
{
    if (m->avr_plc_b > 0x28FF)
        return &r15_HF2;
    if (m->avr_plc_b > 0x6FF)
        return &r15_HF1;
    return &r15_HF0;
}

unsigned r15_take_long_high(r15_model *m, unsigned code, unsigned place,
                            unsigned *moved)
{
    m->avr_ln2 += code;
    m->avr_ln2 -= m->avr_ln2 >> 5;
    m->avr_plc_b += place;
    m->avr_plc_b -= m->avr_plc_b >> 8;
    return move_up(m->chset_b, m->ntopl_b, place & 0xFF, 0xFF, moved) >> 8;
}

unsigned r15_long_bonus(const r15_model *m, uint32_t dist)
{
    return 3 + (dist >= m->max_dist3) + (dist <= 256 ? 8 : 0);
}

unsigned r15_long_finish(r15_model *m, unsigned code, uint32_t dist,
                         unsigned old_avr2)
{
    unsigned old_avr3 = m->avr_ln3;
    unsigned len = code + r15_long_bonus(m, dist);
    if (code != 1 && code != 4) {
        if (code == 0 && dist <= m->max_dist3) {
            m->avr_ln3++;
            m->avr_ln3 -= m->avr_ln3 >> 8;
        } else if (m->avr_ln3 > 0) {
            m->avr_ln3--;
        }
    }
    if (old_avr3 > 0xB0 || (m->avr_plc >= 0x2A00 && old_avr2 < 0x40))
        m->max_dist3 = 0x7F00;
    else
        m->max_dist3 = 0x2001;
    return len;
}

void r15_new_match(r15_model *m, uint32_t dist, unsigned len)
{
    m->old_dist[m->old_dist_ptr++] = dist;
    m->old_dist_ptr &= 3;
    m->last_len = len;
    m->last_dist = dist;
}
