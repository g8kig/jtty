#include "jtty.h"

#include <ctype.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* WSJT-X pack28 constants */
#define CALL28_NTOKENS  2063592U
#define CALL28_MAX22    4194304U
#define CALL28_BASE     (CALL28_NTOKENS + CALL28_MAX22) /* 6257896 */
#define CALL28_MAX      0x0FFFFFFFU

/* Base-36 bounds */
#define BASE36_2_MAX    1296U  /* 36^2 */
#define BASE36_3_MAX    46656U /* 36^3 */

/* GRID4 max value (18 * 18 * 10 * 10 - 1) */
#define GRID4_MAX       32399U

/* 64-character TEXT5 alphabet */
static const char TEXT5_ALPHABET[] =
    "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ +-./?!\"#$%,&*()_'=[]{}<>|:;";

_Static_assert(sizeof(TEXT5_ALPHABET) - 1 == 64, "TEXT5 alphabet must be 64 characters");

/*
 * PACK77_ARRL_SECTIONS (1-based indices 1..86), matching csec in WSJT-X
 * lib/77bit/packjt77.f90 (EMA = 11, GH = 16, NS = 25, TER = 44, DX = 84,
 * PE = 85, NB = 86).
 */
static const char *const ARRL_SECTIONS[JTTY_NUM_ARRL_SECTIONS] = {
    "AB",  "AK",  "AL",  "AR",  "AZ",  "BC",  "CO",  "CT",  "DE",  "EB",
    "EMA", "ENY", "EPA", "EWA", "GA",  "GH",  "IA",  "ID",  "IL",  "IN",
    "KS",  "KY",  "LA",  "LAX", "NS",  "MB",  "MDC", "ME",  "MI",  "MN",
    "MO",  "MS",  "MT",  "NC",  "ND",  "NE",  "NFL", "NH",  "NL",  "NLI",
    "NM",  "NNJ", "NNY", "TER", "NTX", "NV",  "OH",  "OK",  "ONE", "ONN",
    "ONS", "OR",  "ORG", "PAC", "PR",  "QC",  "RI",  "SB",  "SC",  "SCV",
    "SD",  "SDG", "SF",  "SFL", "SJV", "SK",  "SNJ", "STX", "SV",  "TN",
    "UT",  "VA",  "VI",  "VT",  "WCF", "WI",  "WMA", "WNY", "WPA", "WTX",
    "WV",  "WWA", "WY",  "DX",  "PE",  "NB"
};

/* Registered CONTROL phrases (0..17) */
static const char *const CONTROL_PHRASES[JTTY_NUM_CONTROL_PHRASES] = {
    "AGN?",     /*  0 */
    "CALL?",    /*  1 */
    "AGN CALL", /*  2 */
    "NR?",      /*  3 */
    "AGN NR",   /*  4 */
    "EXCH?",    /*  5 */
    "STATE?",   /*  6 */
    "SECTION?", /*  7 */
    "ZONE?",    /*  8 */
    "GRID?",    /*  9 */
    "RPRT?",    /* 10 */
    "QSL TU",   /* 11 */
    "TU",       /* 12 */
    "QRZ?",     /* 13 */
    "QSO B4",   /* 14 */
    "WAIT",     /* 15 */
    "NIL?",     /* 16 */
    "OK?"       /* 17 */
};

/* ---- Helpers ---- */

static bool is_ascii_digit(char c) {
    return c >= '0' && c <= '9';
}

static bool is_ascii_upper(char c) {
    return c >= 'A' && c <= 'Z';
}

static bool is_ascii_alnum_upper(char c) {
    return is_ascii_digit(c) || is_ascii_upper(c);
}

static char to_ascii_upper(char c) {
    if (c >= 'a' && c <= 'z') {
        return (char)(c - 'a' + 'A');
    }
    return c;
}

static int base36_char_val(char c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'A' && c <= 'Z') {
        return 10 + (c - 'A');
    }
    return -1;
}

static char base36_val_char(unsigned int v) {
    if (v < 10U) {
        return (char)('0' + v);
    }
    return (char)('A' + (v - 10U));
}

static int ci_strncmp(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; ++i) {
        char ca = to_ascii_upper(a[i]);
        char cb = to_ascii_upper(b[i]);
        if (ca != cb || ca == '\0' || cb == '\0') {
            return (int)(unsigned char)ca - (int)(unsigned char)cb;
        }
    }
    return 0;
}

static int ci_strcmp(const char *a, const char *b) {
    while (*a && *b) {
        char ca = to_ascii_upper(*a++);
        char cb = to_ascii_upper(*b++);
        if (ca != cb) {
            return (int)(unsigned char)ca - (int)(unsigned char)cb;
        }
    }
    return (int)(unsigned char)to_ascii_upper(*a) - (int)(unsigned char)to_ascii_upper(*b);
}

static jtty_err_t parse_u32_digits(const char *s, size_t len, uint32_t max_val,
                                   bool allow_leading_zero, uint32_t *out_val) {
    if (!s || len == 0 || len > 6 || !out_val) {
        return JTTY_ERR_INVALID_RANGE;
    }
    if (!allow_leading_zero && len > 1 && s[0] == '0') {
        return JTTY_ERR_INVALID_RANGE;
    }
    uint32_t v = 0;
    for (size_t i = 0; i < len; ++i) {
        if (!is_ascii_digit(s[i])) {
            return JTTY_ERR_INVALID_RANGE;
        }
        v = v * 10U + (uint32_t)(s[i] - '0');
        if (v > max_val) {
            return JTTY_ERR_INVALID_RANGE;
        }
    }
    *out_val = v;
    return JTTY_OK;
}

/* Uppercase, trim leading/trailing ASCII spaces, collapse repeated ASCII spaces.
 * Rejects non-printable characters if strict_ascii is true. */
static jtty_err_t fold_and_collapse_spaces(const char *in, size_t max_in,
                                           char *out, size_t out_size,
                                           bool map_unsupported_to_hash) {
    if (!in || !out || out_size == 0) {
        return JTTY_ERR_INVALID_ARG;
    }
    size_t in_len = strlen(in);
    if (max_in > 0 && in_len > max_in) {
        in_len = max_in;
    }

    size_t w = 0;
    bool prev_space = true; /* skips leading spaces */
    for (size_t i = 0; i < in_len; ++i) {
        char c = to_ascii_upper(in[i]);
        if (c == ' ') {
            if (!prev_space) {
                if (w + 1 >= out_size) {
                    return JTTY_ERR_BUFFER_TOO_SMALL;
                }
                out[w++] = ' ';
                prev_space = true;
            }
            continue;
        }
        if (map_unsupported_to_hash && jtty_text5_char_to_val(c) < 0) {
            c = '#';
        }
        if (w + 1 >= out_size) {
            return JTTY_ERR_BUFFER_TOO_SMALL;
        }
        out[w++] = c;
        prev_space = false;
    }
    while (w > 0 && out[w - 1] == ' ') {
        --w;
    }
    out[w] = '\0';
    return JTTY_OK;
}

/* ---- Error & Profile Helpers ---- */

const char *jtty_err_str(jtty_err_t err) {
    switch (err) {
        case JTTY_OK:                   return "ok";
        case JTTY_ERR_INVALID_ARG:      return "invalid argument";
        case JTTY_ERR_INVALID_FRAME:    return "invalid frame";
        case JTTY_ERR_INVALID_CALL:     return "invalid standard callsign";
        case JTTY_ERR_INVALID_TOKEN:    return "invalid base-36 token";
        case JTTY_ERR_INVALID_RANGE:    return "field value out of range";
        case JTTY_ERR_INVALID_GRID:     return "invalid Maidenhead GRID4";
        case JTTY_ERR_INVALID_SECTION:  return "invalid ARRL/RAC section";
        case JTTY_ERR_INVALID_PHRASE:   return "invalid CONTROL phrase";
        case JTTY_ERR_INVALID_EXCHANGE: return "invalid exchange";
        case JTTY_ERR_INVALID_TAG:      return "invalid N1MM JTTY tag";
        case JTTY_ERR_EMPTY:            return "empty message";
        case JTTY_ERR_TOO_LONG:         return "message exceeds 80 characters";
        case JTTY_ERR_BUFFER_TOO_SMALL: return "output buffer too small";
        default:                        return "unknown error";
    }
}

jtty_err_t jtty_parse_profile(const char *str, jtty_profile_t *out_profile) {
    if (!str || !out_profile) {
        return JTTY_ERR_INVALID_ARG;
    }
    if (ci_strcmp(str, "unknown") == 0) {
        *out_profile = JTTY_PROFILE_UNKNOWN;
        return JTTY_OK;
    }
    if (ci_strcmp(str, "field-day") == 0) {
        *out_profile = JTTY_PROFILE_FIELD_DAY;
        return JTTY_OK;
    }
    if (ci_strcmp(str, "rtty-roundup") == 0) {
        *out_profile = JTTY_PROFILE_RTTY_ROUNDUP;
        return JTTY_OK;
    }
    return JTTY_ERR_INVALID_ARG;
}

/* ---- TEXT5 Alphabet ---- */

int jtty_text5_char_to_val(char c) {
    for (int i = 0; i < 64; ++i) {
        if (TEXT5_ALPHABET[i] == c) {
            return i;
        }
    }
    return -1;
}

char jtty_text5_val_to_char(uint8_t val) {
    if (val >= 64U) {
        return '#';
    }
    return TEXT5_ALPHABET[val];
}

/* ---- ARRL Sections & CONTROL Phrases ---- */

uint8_t jtty_arrl_section_lookup(const char *sec) {
    if (!sec || sec[0] == '\0') {
        return 0;
    }
    for (uint8_t i = 0; i < JTTY_NUM_ARRL_SECTIONS; ++i) {
        if (strcmp(ARRL_SECTIONS[i], sec) == 0) {
            return (uint8_t)(i + 1U);
        }
    }
    return 0;
}

const char *jtty_arrl_section_name(uint8_t section_id) {
    if (section_id < 1U || section_id > JTTY_NUM_ARRL_SECTIONS) {
        return NULL;
    }
    return ARRL_SECTIONS[section_id - 1U];
}

int jtty_control_phrase_lookup(const char *phrase) {
    if (!phrase || phrase[0] == '\0') {
        return -1;
    }
    for (int i = 0; i < JTTY_NUM_CONTROL_PHRASES; ++i) {
        if (strcmp(CONTROL_PHRASES[i], phrase) == 0) {
            return i;
        }
    }
    return -1;
}

const char *jtty_control_phrase_name(uint8_t phrase_id) {
    if (phrase_id >= JTTY_NUM_CONTROL_PHRASES) {
        return NULL;
    }
    return CONTROL_PHRASES[phrase_id];
}

/* ---- Base-36 2/3-Char Token Codec ---- */

jtty_err_t jtty_base36_encode(const char *token, uint8_t *out_len1, uint16_t *out_tok16) {
    if (!token || !out_len1 || !out_tok16) {
        return JTTY_ERR_INVALID_ARG;
    }
    size_t len = strlen(token);
    if (len != 2 && len != 3) {
        return JTTY_ERR_INVALID_TOKEN;
    }
    uint32_t acc = 0;
    for (size_t i = 0; i < len; ++i) {
        int v = base36_char_val(token[i]);
        if (v < 0) {
            return JTTY_ERR_INVALID_TOKEN;
        }
        acc = acc * 36U + (uint32_t)v;
    }
    if (len == 2) {
        if (acc >= BASE36_2_MAX) {
            return JTTY_ERR_INVALID_TOKEN;
        }
        *out_len1 = 0;
        *out_tok16 = (uint16_t)acc;
        return JTTY_OK;
    }
    /* len == 3: leading zero is invalid because value < 36^2 has canonical 2-char form */
    if (acc < BASE36_2_MAX || acc >= BASE36_3_MAX) {
        return JTTY_ERR_INVALID_TOKEN;
    }
    *out_len1 = 1;
    *out_tok16 = (uint16_t)acc;
    return JTTY_OK;
}

jtty_err_t jtty_base36_decode(uint8_t len1, uint16_t tok16, char out_token[4]) {
    if (!out_token || len1 > 1U) {
        return JTTY_ERR_INVALID_ARG;
    }
    if (len1 == 0U) {
        if (tok16 >= BASE36_2_MAX) {
            return JTTY_ERR_INVALID_TOKEN;
        }
        out_token[0] = base36_val_char(tok16 / 36U);
        out_token[1] = base36_val_char(tok16 % 36U);
        out_token[2] = '\0';
        return JTTY_OK;
    }
    if (tok16 < BASE36_2_MAX || tok16 >= BASE36_3_MAX) {
        return JTTY_ERR_INVALID_TOKEN;
    }
    unsigned int v = tok16;
    out_token[2] = base36_val_char(v % 36U);
    v /= 36U;
    out_token[1] = base36_val_char(v % 36U);
    v /= 36U;
    out_token[0] = base36_val_char(v);
    out_token[3] = '\0';
    return JTTY_OK;
}

static bool token_has_letter(const char *s) {
    for (; *s; ++s) {
        if (is_ascii_upper(*s)) {
            return true;
        }
    }
    return false;
}

/* ---- Maidenhead GRID4 Codec ---- */

jtty_err_t jtty_grid4_encode(const char *grid, uint16_t *out_code15) {
    if (!grid || !out_code15) {
        return JTTY_ERR_INVALID_ARG;
    }
    if (strlen(grid) != 4) {
        return JTTY_ERR_INVALID_GRID;
    }
    if (grid[0] < 'A' || grid[0] > 'R' ||
        grid[1] < 'A' || grid[1] > 'R' ||
        !is_ascii_digit(grid[2]) || !is_ascii_digit(grid[3])) {
        return JTTY_ERR_INVALID_GRID;
    }
    uint16_t f1 = (uint16_t)(grid[0] - 'A');
    uint16_t f2 = (uint16_t)(grid[1] - 'A');
    uint16_t d1 = (uint16_t)(grid[2] - '0');
    uint16_t d2 = (uint16_t)(grid[3] - '0');
    *out_code15 = (uint16_t)((((f1 * 18U + f2) * 10U + d1) * 10U) + d2);
    return JTTY_OK;
}

jtty_err_t jtty_grid4_decode(uint16_t code15, char out_grid[5]) {
    if (!out_grid) {
        return JTTY_ERR_INVALID_ARG;
    }
    if (code15 > GRID4_MAX) {
        return JTTY_ERR_INVALID_GRID;
    }
    unsigned int v = code15;
    unsigned int d2 = v % 10U; v /= 10U;
    unsigned int d1 = v % 10U; v /= 10U;
    unsigned int f2 = v % 18U;
    unsigned int f1 = v / 18U;
    out_grid[0] = (char)('A' + f1);
    out_grid[1] = (char)('A' + f2);
    out_grid[2] = (char)('0' + d1);
    out_grid[3] = (char)('0' + d2);
    out_grid[4] = '\0';
    return JTTY_OK;
}

/* ---- Standard WSJT-X pack28 / unpack28 ---- */

static int call28_index_a1(char c) {
    if (c == ' ') return 0;
    if (c >= '0' && c <= '9') return 1 + (c - '0');
    if (c >= 'A' && c <= 'Z') return 11 + (c - 'A');
    return -1;
}

static int call28_index_a2(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'A' && c <= 'Z') return 10 + (c - 'A');
    return -1;
}

static int call28_index_a3(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    return -1;
}

static int call28_index_a4(char c) {
    if (c == ' ') return 0;
    if (c >= 'A' && c <= 'Z') return 1 + (c - 'A');
    return -1;
}

static char call28_char_a1(unsigned int i) {
    if (i == 0U) return ' ';
    if (i <= 10U) return (char)('0' + (i - 1U));
    return (char)('A' + (i - 11U));
}

static char call28_char_a2(unsigned int i) {
    if (i < 10U) return (char)('0' + i);
    return (char)('A' + (i - 10U));
}

static char call28_char_a4(unsigned int i) {
    if (i == 0U) return ' ';
    return (char)('A' + (i - 1U));
}

static jtty_err_t pack28_raw(const char *call, uint32_t *out_call28) {
    if (!call || !out_call28) {
        return JTTY_ERR_INVALID_ARG;
    }
    size_t len = strlen(call);
    if (len < 3 || len > 6) {
        return JTTY_ERR_INVALID_CALL;
    }
    for (size_t i = 0; i < len; ++i) {
        if (!is_ascii_alnum_upper(call[i])) {
            return JTTY_ERR_INVALID_CALL;
        }
    }

    /* Match WSJT-X packjt77.f90 pack28 standard-callsign rules:
     * Find the last digit in positions 2..len (1-based) as iarea (must be 2 or 3). */
    int iarea = -1;
    for (int i = (int)len - 1; i >= 1; --i) {
        if (is_ascii_digit(call[i])) {
            iarea = i + 1; /* 1-based: 2 or 3 */
            break;
        }
    }
    if (iarea < 2 || iarea > 3) {
        return JTTY_ERR_INVALID_CALL;
    }

    int npdig = 0;
    int nplet = 0;
    for (int i = 0; i < iarea - 1; ++i) {
        if (is_ascii_digit(call[i])) ++npdig;
        if (is_ascii_upper(call[i])) ++nplet;
    }
    int nslet = 0;
    for (int i = iarea; i < (int)len; ++i) {
        if (!is_ascii_upper(call[i])) {
            return JTTY_ERR_INVALID_CALL;
        }
        ++nslet;
    }
    if (nplet == 0 || npdig >= iarea - 1 || nslet < 1 || nslet > 3) {
        return JTTY_ERR_INVALID_CALL;
    }

    char c6[6] = {' ', ' ', ' ', ' ', ' ', ' '};
    if (iarea == 2) {
        for (size_t i = 0; i < len; ++i) {
            c6[i + 1] = call[i];
        }
    } else {
        for (size_t i = 0; i < len; ++i) {
            c6[i] = call[i];
        }
    }

    int i1 = call28_index_a1(c6[0]);
    int i2 = call28_index_a2(c6[1]);
    int i3 = call28_index_a3(c6[2]);
    int i4 = call28_index_a4(c6[3]);
    int i5 = call28_index_a4(c6[4]);
    int i6 = call28_index_a4(c6[5]);
    if (i1 < 0 || i2 < 0 || i3 < 0 || i4 <= 0 || i5 < 0 || i6 < 0) {
        return JTTY_ERR_INVALID_CALL;
    }

    uint32_t n = (uint32_t)i1;
    n = n * 36U + (uint32_t)i2;
    n = n * 10U + (uint32_t)i3;
    n = n * 27U + (uint32_t)i4;
    n = n * 27U + (uint32_t)i5;
    n = n * 27U + (uint32_t)i6;

    *out_call28 = n + CALL28_BASE;
    return JTTY_OK;
}

static jtty_err_t unpack28_raw(uint32_t call28, char out_call[8]) {
    if (!out_call) {
        return JTTY_ERR_INVALID_ARG;
    }
    if (call28 < CALL28_BASE || call28 > CALL28_MAX) {
        return JTTY_ERR_INVALID_CALL;
    }

    uint32_t n = call28 - CALL28_BASE;
    unsigned int i6 = n % 27U; n /= 27U;
    unsigned int i5 = n % 27U; n /= 27U;
    unsigned int i4 = n % 27U; n /= 27U;
    unsigned int i3 = n % 10U; n /= 10U;
    unsigned int i2 = n % 36U; n /= 36U;
    unsigned int i1 = n;
    if (i1 >= 37U) {
        return JTTY_ERR_INVALID_CALL;
    }

    char c6[6];
    c6[0] = call28_char_a1(i1);
    c6[1] = call28_char_a2(i2);
    c6[2] = (char)('0' + i3);
    c6[3] = call28_char_a4(i4);
    c6[4] = call28_char_a4(i5);
    c6[5] = call28_char_a4(i6);

    /* Left-justify (strip optional leading space) and reject embedded spaces */
    size_t start = (c6[0] == ' ') ? 1 : 0;
    size_t end = 6;
    while (end > start && c6[end - 1] == ' ') {
        --end;
    }
    for (size_t i = start; i < end; ++i) {
        if (c6[i] == ' ') {
            return JTTY_ERR_INVALID_CALL;
        }
    }

    size_t len = end - start;
    memcpy(out_call, c6 + start, len);
    out_call[len] = '\0';
    return JTTY_OK;
}

jtty_err_t jtty_pack28(const char *call, uint32_t *out_call28) {
    uint32_t val = 0;
    jtty_err_t err = pack28_raw(call, &val);
    if (err != JTTY_OK) {
        return err;
    }
    char check[8];
    err = unpack28_raw(val, check);
    if (err != JTTY_OK || strcmp(call, check) != 0) {
        return JTTY_ERR_INVALID_CALL;
    }
    *out_call28 = val;
    return JTTY_OK;
}

jtty_err_t jtty_unpack28(uint32_t call28, char out_call[8]) {
    char tmp[8];
    jtty_err_t err = unpack28_raw(call28, tmp);
    if (err != JTTY_OK) {
        return err;
    }
    uint32_t check = 0;
    err = pack28_raw(tmp, &check);
    if (err != JTTY_OK || check != call28) {
        return JTTY_ERR_INVALID_CALL;
    }
    memcpy(out_call, tmp, sizeof(tmp));
    return JTTY_OK;
}

/* ---- Single-Frame Wire Codec ---- */

static jtty_err_t validate_exch_num_domain(jtty_num_kind_t kind, uint32_t value) {
    switch (kind) {
        case JTTY_NUM_SERIAL:
        case JTTY_NUM_AGE:
        case JTTY_NUM_POWER:
        case JTTY_NUM_CHECK:
        case JTTY_NUM_GENERIC_NUMERIC:
            return (value <= 131071U) ? JTTY_OK : JTTY_ERR_INVALID_RANGE;
        case JTTY_NUM_CQ_ZONE:
            return (value >= 1U && value <= 40U) ? JTTY_OK : JTTY_ERR_INVALID_RANGE;
        case JTTY_NUM_ITU_ZONE:
            return (value >= 1U && value <= 90U) ? JTTY_OK : JTTY_ERR_INVALID_RANGE;
        case JTTY_NUM_FIRST_LICENSE_YEAR:
            return (value <= 9999U) ? JTTY_OK : JTTY_ERR_INVALID_RANGE;
        default:
            return JTTY_ERR_INVALID_FRAME;
    }
}

jtty_err_t jtty_encode_frame(const jtty_atom_t *atom, uint64_t *out_frame) {
    if (!atom || !out_frame) {
        return JTTY_ERR_INVALID_ARG;
    }

    uint32_t grammar32 = 0;

    switch (atom->type) {
        case JTTY_ATOM_CALL: {
            uint32_t call28 = 0;
            jtty_err_t err = jtty_pack28(atom->u.call.call, &call28);
            if (err != JTTY_OK) {
                return err;
            }
            uint32_t i2, n2;
            switch (atom->u.call.action) {
                case JTTY_CALL_CQ:     i2 = 0; n2 = 0; break;
                case JTTY_CALL_ONLY:   i2 = 0; n2 = 1; break;
                case JTTY_CALL_TU_CQ:  i2 = 0; n2 = 2; break;
                case JTTY_CALL_TU:     i2 = 0; n2 = 3; break;
                case JTTY_CALL_AGN:    i2 = 1; n2 = 0; break;
                case JTTY_CALL_TU_NOW: i2 = 1; n2 = 1; break;
                default: return JTTY_ERR_INVALID_ARG;
            }
            grammar32 = (call28 << 4) | (n2 << 2) | i2;
            break;
        }

        case JTTY_ATOM_EXCH_NUM: {
            if (atom->u.exch_num.role > 1U) {
                return JTTY_ERR_INVALID_RANGE;
            }
            jtty_err_t err = validate_exch_num_domain(atom->u.exch_num.kind,
                                                      atom->u.exch_num.value);
            if (err != JTTY_OK) {
                return err;
            }
            uint32_t body27 = ((uint32_t)atom->u.exch_num.role << 26) |
                              ((uint32_t)atom->u.exch_num.kind << 22) |
                              ((atom->u.exch_num.value & 0x1FFFFU) << 5);
            grammar32 = (body27 << 5) | ((uint32_t)JTTY_FAM_EXCH_NUM << 2) | JTTY_I2_STRUCT30;
            break;
        }

        case JTTY_ATOM_EXCH_LOC: {
            if (atom->u.exch_loc.role > 1U ||
                (unsigned int)atom->u.exch_loc.kind > (unsigned int)JTTY_LOC_LOCAL_ADMIN_CODE) {
                return JTTY_ERR_INVALID_RANGE;
            }
            uint8_t len1 = 0;
            uint16_t tok16 = 0;
            jtty_err_t err = jtty_base36_encode(atom->u.exch_loc.token, &len1, &tok16);
            if (err != JTTY_OK) {
                return err;
            }
            uint32_t body27 = ((uint32_t)atom->u.exch_loc.role << 26) |
                              ((uint32_t)atom->u.exch_loc.kind << 22) |
                              ((uint32_t)len1 << 21) |
                              ((uint32_t)tok16 << 5);
            grammar32 = (body27 << 5) | ((uint32_t)JTTY_FAM_EXCH_LOC << 2) | JTTY_I2_STRUCT30;
            break;
        }

        case JTTY_ATOM_ZONE_LOC3: {
            if (atom->u.zone_loc3.cq_zone < 1U || atom->u.zone_loc3.cq_zone > 40U) {
                return JTTY_ERR_INVALID_RANGE;
            }
            uint8_t len1 = 0;
            uint16_t tok16 = 0;
            jtty_err_t err = jtty_base36_encode(atom->u.zone_loc3.token, &len1, &tok16);
            if (err != JTTY_OK) {
                return err;
            }
            uint32_t pair23 = ((uint32_t)atom->u.zone_loc3.cq_zone << 17) |
                              ((uint32_t)len1 << 16) |
                              (uint32_t)tok16;
            uint32_t body27 = ((uint32_t)JTTY_PAIR_ZONE_LOC3 << 24) | (pair23 << 1);
            grammar32 = (body27 << 5) | ((uint32_t)JTTY_FAM_EXCH_PAIR << 2) | JTTY_I2_STRUCT30;
            break;
        }

        case JTTY_ATOM_CLASS_SECTION: {
            uint8_t cnt = atom->u.class_section.count;
            char cls = atom->u.class_section.class_letter;
            uint8_t sec = atom->u.class_section.section_id;
            if (cnt < 1U || cnt > 32U || cls < 'A' || cls > 'F') {
                return JTTY_ERR_INVALID_RANGE;
            }
            if (sec < 1U || sec > JTTY_NUM_ARRL_SECTIONS) {
                return JTTY_ERR_INVALID_SECTION;
            }
            uint32_t cls3 = (uint32_t)(cls - 'A');
            uint32_t pair23 = ((uint32_t)cnt << 17) | (cls3 << 14) | ((uint32_t)sec << 7);
            uint32_t body27 = ((uint32_t)JTTY_PAIR_CLASS_SECTION << 24) | (pair23 << 1);
            grammar32 = (body27 << 5) | ((uint32_t)JTTY_FAM_EXCH_PAIR << 2) | JTTY_I2_STRUCT30;
            break;
        }

        case JTTY_ATOM_EXCH_NUM_TIME: {
            if (atom->u.exch_num_time.role > 1U ||
                atom->u.exch_num_time.serial > 16383U ||
                atom->u.exch_num_time.minute_of_day > 1439U) {
                return JTTY_ERR_INVALID_RANGE;
            }
            uint32_t body27 = ((uint32_t)atom->u.exch_num_time.role << 26) |
                              ((uint32_t)atom->u.exch_num_time.serial << 12) |
                              ((uint32_t)atom->u.exch_num_time.minute_of_day << 1);
            grammar32 = (body27 << 5) | ((uint32_t)JTTY_FAM_EXCH_NUM_TIME << 2) | JTTY_I2_STRUCT30;
            break;
        }

        case JTTY_ATOM_CONTROL: {
            if (atom->u.control.phrase_id >= JTTY_NUM_CONTROL_PHRASES) {
                return JTTY_ERR_INVALID_PHRASE;
            }
            uint32_t sub23 = (uint32_t)atom->u.control.phrase_id << 16;
            uint32_t body27 = ((uint32_t)JTTY_MISC_CONTROL << 23) | sub23;
            grammar32 = (body27 << 5) | ((uint32_t)JTTY_FAM_MISC << 2) | JTTY_I2_STRUCT30;
            break;
        }

        case JTTY_ATOM_GRID4: {
            if (atom->u.grid4.role > 1U) {
                return JTTY_ERR_INVALID_RANGE;
            }
            uint16_t code15 = 0;
            jtty_err_t err = jtty_grid4_encode(atom->u.grid4.grid, &code15);
            if (err != JTTY_OK) {
                return err;
            }
            uint32_t sub23 = ((uint32_t)atom->u.grid4.role << 22) | ((uint32_t)code15 << 7);
            uint32_t body27 = ((uint32_t)JTTY_MISC_GRID4 << 23) | sub23;
            grammar32 = (body27 << 5) | ((uint32_t)JTTY_FAM_MISC << 2) | JTTY_I2_STRUCT30;
            break;
        }

        case JTTY_ATOM_TEXT5: {
            uint32_t acc = 0;
            for (int i = 0; i < 5; ++i) {
                int v = jtty_text5_char_to_val(atom->u.text5.chars[i]);
                if (v < 0) {
                    return JTTY_ERR_INVALID_ARG;
                }
                acc = (acc << 6) | (uint32_t)v;
            }
            grammar32 = (acc << 2) | JTTY_I2_TEXT5;
            break;
        }

        default:
            return JTTY_ERR_INVALID_ARG;
    }

    if (grammar32 == 0U) {
        return JTTY_ERR_INVALID_FRAME;
    }

    /* Bits 1-32: grammar32, Bit 33: reserved (0), Bit 34: EOM */
    *out_frame = ((uint64_t)grammar32 << 2) | (atom->eom ? 1ULL : 0ULL);
    return JTTY_OK;
}

jtty_err_t jtty_decode_frame(uint64_t frame, jtty_atom_t *out_atom) {
    if (!out_atom) {
        return JTTY_ERR_INVALID_ARG;
    }
    if ((frame & ~JTTY_FRAME_MASK) != 0ULL) {
        return JTTY_ERR_INVALID_FRAME;
    }
    /* Bit 33 (LSB index 1) is reserved and shall be zero */
    if (((frame >> 1) & 1ULL) != 0ULL) {
        return JTTY_ERR_INVALID_FRAME;
    }

    uint32_t grammar32 = (uint32_t)(frame >> 2);
    if (grammar32 == 0U) {
        return JTTY_ERR_INVALID_FRAME; /* All-zero grammar sentinel */
    }

    jtty_atom_t atom;
    memset(&atom, 0, sizeof(atom));
    atom.eom = (frame & 1ULL) != 0ULL;

    uint32_t i2 = grammar32 & 0x3U;

    if (i2 == JTTY_I2_CALL0 || i2 == JTTY_I2_CALL1) {
        uint32_t n2 = (grammar32 >> 2) & 0x3U;
        uint32_t call28 = (grammar32 >> 4) & 0x0FFFFFFFU;

        if (i2 == JTTY_I2_CALL1 && n2 >= 2U) {
            return JTTY_ERR_INVALID_FRAME; /* 1.2 and 1.3 reserved */
        }

        char call[8];
        jtty_err_t err = jtty_unpack28(call28, call);
        if (err != JTTY_OK) {
            return JTTY_ERR_INVALID_FRAME;
        }

        atom.type = JTTY_ATOM_CALL;
        if (i2 == 0U) {
            atom.u.call.action = (jtty_call_action_t)n2;
        } else {
            atom.u.call.action = (n2 == 0U) ? JTTY_CALL_AGN : JTTY_CALL_TU_NOW;
        }
        memcpy(atom.u.call.call, call, sizeof(call));
        *out_atom = atom;
        return JTTY_OK;
    }

    if (i2 == JTTY_I2_TEXT5) {
        atom.type = JTTY_ATOM_TEXT5;
        atom.u.text5.chars[0] = jtty_text5_val_to_char((uint8_t)((grammar32 >> 26) & 0x3FU));
        atom.u.text5.chars[1] = jtty_text5_val_to_char((uint8_t)((grammar32 >> 20) & 0x3FU));
        atom.u.text5.chars[2] = jtty_text5_val_to_char((uint8_t)((grammar32 >> 14) & 0x3FU));
        atom.u.text5.chars[3] = jtty_text5_val_to_char((uint8_t)((grammar32 >> 8) & 0x3FU));
        atom.u.text5.chars[4] = jtty_text5_val_to_char((uint8_t)((grammar32 >> 2) & 0x3FU));
        atom.u.text5.chars[5] = '\0';
        *out_atom = atom;
        return JTTY_OK;
    }

    /* i2 == JTTY_I2_STRUCT30 */
    uint32_t family3 = (grammar32 >> 2) & 0x7U;
    uint32_t body27 = (grammar32 >> 5) & 0x07FFFFFFU;

    switch (family3) {
        case JTTY_FAM_EXCH_NUM: {
            uint32_t zero5 = body27 & 0x1FU;
            if (zero5 != 0U) {
                return JTTY_ERR_INVALID_FRAME;
            }
            uint8_t role = (uint8_t)((body27 >> 26) & 0x1U);
            uint8_t kind = (uint8_t)((body27 >> 22) & 0xFU);
            uint32_t value = (body27 >> 5) & 0x1FFFFU;
            if (kind > (uint8_t)JTTY_NUM_GENERIC_NUMERIC) {
                return JTTY_ERR_INVALID_FRAME;
            }
            if (validate_exch_num_domain((jtty_num_kind_t)kind, value) != JTTY_OK) {
                return JTTY_ERR_INVALID_FRAME;
            }
            atom.type = JTTY_ATOM_EXCH_NUM;
            atom.u.exch_num.role = role;
            atom.u.exch_num.kind = (jtty_num_kind_t)kind;
            atom.u.exch_num.value = value;
            *out_atom = atom;
            return JTTY_OK;
        }

        case JTTY_FAM_EXCH_LOC: {
            uint32_t zero5 = body27 & 0x1FU;
            if (zero5 != 0U) {
                return JTTY_ERR_INVALID_FRAME;
            }
            uint8_t role = (uint8_t)((body27 >> 26) & 0x1U);
            uint8_t kind = (uint8_t)((body27 >> 22) & 0xFU);
            uint8_t len1 = (uint8_t)((body27 >> 21) & 0x1U);
            uint16_t tok16 = (uint16_t)((body27 >> 5) & 0xFFFFU);
            if (kind > (uint8_t)JTTY_LOC_LOCAL_ADMIN_CODE) {
                return JTTY_ERR_INVALID_FRAME;
            }
            char token[4];
            if (jtty_base36_decode(len1, tok16, token) != JTTY_OK) {
                return JTTY_ERR_INVALID_FRAME;
            }
            atom.type = JTTY_ATOM_EXCH_LOC;
            atom.u.exch_loc.role = role;
            atom.u.exch_loc.kind = (jtty_loc_kind_t)kind;
            memcpy(atom.u.exch_loc.token, token, sizeof(token));
            *out_atom = atom;
            return JTTY_OK;
        }

        case JTTY_FAM_EXCH_PAIR: {
            uint32_t zero1 = body27 & 0x1U;
            if (zero1 != 0U) {
                return JTTY_ERR_INVALID_FRAME;
            }
            uint8_t schema3 = (uint8_t)((body27 >> 24) & 0x7U);
            uint32_t pair23 = (body27 >> 1) & 0x7FFFFFU;

            if (schema3 == JTTY_PAIR_ZONE_LOC3) {
                uint8_t zone = (uint8_t)((pair23 >> 17) & 0x3FU);
                uint8_t len1 = (uint8_t)((pair23 >> 16) & 0x1U);
                uint16_t tok16 = (uint16_t)(pair23 & 0xFFFFU);
                if (zone < 1U || zone > 40U) {
                    return JTTY_ERR_INVALID_FRAME;
                }
                char token[4];
                if (jtty_base36_decode(len1, tok16, token) != JTTY_OK) {
                    return JTTY_ERR_INVALID_FRAME;
                }
                atom.type = JTTY_ATOM_ZONE_LOC3;
                atom.u.zone_loc3.cq_zone = zone;
                memcpy(atom.u.zone_loc3.token, token, sizeof(token));
                *out_atom = atom;
                return JTTY_OK;
            }

            if (schema3 == JTTY_PAIR_CLASS_SECTION) {
                uint32_t zero7 = pair23 & 0x7FU;
                if (zero7 != 0U) {
                    return JTTY_ERR_INVALID_FRAME;
                }
                uint8_t count = (uint8_t)((pair23 >> 17) & 0x3FU);
                uint8_t cls3 = (uint8_t)((pair23 >> 14) & 0x7U);
                uint8_t sec7 = (uint8_t)((pair23 >> 7) & 0x7FU);
                if (count < 1U || count > 32U || cls3 > 5U ||
                    sec7 < 1U || sec7 > JTTY_NUM_ARRL_SECTIONS) {
                    return JTTY_ERR_INVALID_FRAME;
                }
                atom.type = JTTY_ATOM_CLASS_SECTION;
                atom.u.class_section.count = count;
                atom.u.class_section.class_letter = (char)('A' + cls3);
                atom.u.class_section.section_id = sec7;
                *out_atom = atom;
                return JTTY_OK;
            }

            return JTTY_ERR_INVALID_FRAME; /* schema 2..7 reserved */
        }

        case JTTY_FAM_EXCH_NUM_TIME: {
            uint32_t zero1 = body27 & 0x1U;
            if (zero1 != 0U) {
                return JTTY_ERR_INVALID_FRAME;
            }
            uint8_t role = (uint8_t)((body27 >> 26) & 0x1U);
            uint16_t serial = (uint16_t)((body27 >> 12) & 0x3FFFU);
            uint16_t minute = (uint16_t)((body27 >> 1) & 0x7FFU);
            if (minute > 1439U) {
                return JTTY_ERR_INVALID_FRAME;
            }
            atom.type = JTTY_ATOM_EXCH_NUM_TIME;
            atom.u.exch_num_time.role = role;
            atom.u.exch_num_time.serial = serial;
            atom.u.exch_num_time.minute_of_day = minute;
            *out_atom = atom;
            return JTTY_OK;
        }

        case JTTY_FAM_MISC: {
            uint8_t subtype4 = (uint8_t)((body27 >> 23) & 0xFU);
            uint32_t sub23 = body27 & 0x7FFFFFU;

            if (subtype4 == JTTY_MISC_CONTROL) {
                uint32_t zero16 = sub23 & 0xFFFFU;
                if (zero16 != 0U) {
                    return JTTY_ERR_INVALID_FRAME;
                }
                uint8_t phrase7 = (uint8_t)((sub23 >> 16) & 0x7FU);
                if (phrase7 >= JTTY_NUM_CONTROL_PHRASES) {
                    return JTTY_ERR_INVALID_FRAME;
                }
                atom.type = JTTY_ATOM_CONTROL;
                atom.u.control.phrase_id = phrase7;
                *out_atom = atom;
                return JTTY_OK;
            }

            if (subtype4 == JTTY_MISC_GRID4) {
                uint32_t zero7 = sub23 & 0x7FU;
                if (zero7 != 0U) {
                    return JTTY_ERR_INVALID_FRAME;
                }
                uint8_t role = (uint8_t)((sub23 >> 22) & 0x1U);
                uint16_t code15 = (uint16_t)((sub23 >> 7) & 0x7FFFU);
                char grid[5];
                if (jtty_grid4_decode(code15, grid) != JTTY_OK) {
                    return JTTY_ERR_INVALID_FRAME;
                }
                atom.type = JTTY_ATOM_GRID4;
                atom.u.grid4.role = role;
                memcpy(atom.u.grid4.grid, grid, sizeof(grid));
                *out_atom = atom;
                return JTTY_OK;
            }

            return JTTY_ERR_INVALID_FRAME; /* subtype 2..15 reserved */
        }

        default:
            /* Families 101, 110, 111 are reserved/invalid in v1 */
            return JTTY_ERR_INVALID_FRAME;
    }
}

jtty_err_t jtty_render_atom(const jtty_atom_t *atom, char *out_buf, size_t out_size) {
    if (!atom || !out_buf || out_size == 0) {
        return JTTY_ERR_INVALID_ARG;
    }

    int n = -1;
    switch (atom->type) {
        case JTTY_ATOM_CALL:
            switch (atom->u.call.action) {
                case JTTY_CALL_CQ:     n = snprintf(out_buf, out_size, "CQ %s CQ", atom->u.call.call); break;
                case JTTY_CALL_ONLY:   n = snprintf(out_buf, out_size, "%s", atom->u.call.call); break;
                case JTTY_CALL_TU_CQ:  n = snprintf(out_buf, out_size, "TU %s CQ", atom->u.call.call); break;
                case JTTY_CALL_TU:     n = snprintf(out_buf, out_size, "%s TU", atom->u.call.call); break;
                case JTTY_CALL_AGN:    n = snprintf(out_buf, out_size, "%s AGN?", atom->u.call.call); break;
                case JTTY_CALL_TU_NOW: n = snprintf(out_buf, out_size, "TU NOW %s", atom->u.call.call); break;
                default: return JTTY_ERR_INVALID_ARG;
            }
            break;

        case JTTY_ATOM_EXCH_NUM: {
            const char *pfx = atom->u.exch_num.role ? "599 " : "";
            unsigned int v = atom->u.exch_num.value;
            switch (atom->u.exch_num.kind) {
                case JTTY_NUM_SERIAL:             n = snprintf(out_buf, out_size, "%s%03u", pfx, v); break;
                case JTTY_NUM_CQ_ZONE:
                case JTTY_NUM_ITU_ZONE:
                case JTTY_NUM_CHECK:              n = snprintf(out_buf, out_size, "%s%02u", pfx, v); break;
                case JTTY_NUM_AGE:
                case JTTY_NUM_POWER:
                case JTTY_NUM_GENERIC_NUMERIC:    n = snprintf(out_buf, out_size, "%s%u", pfx, v); break;
                case JTTY_NUM_FIRST_LICENSE_YEAR: n = snprintf(out_buf, out_size, "%s%04u", pfx, v); break;
                default: return JTTY_ERR_INVALID_ARG;
            }
            break;
        }

        case JTTY_ATOM_EXCH_LOC:
            n = snprintf(out_buf, out_size, "%s%s",
                         atom->u.exch_loc.role ? "599 " : "",
                         atom->u.exch_loc.token);
            break;

        case JTTY_ATOM_ZONE_LOC3:
            n = snprintf(out_buf, out_size, "599 %02u %s",
                         (unsigned int)atom->u.zone_loc3.cq_zone,
                         atom->u.zone_loc3.token);
            break;

        case JTTY_ATOM_CLASS_SECTION: {
            const char *sec = jtty_arrl_section_name(atom->u.class_section.section_id);
            if (!sec) {
                return JTTY_ERR_INVALID_SECTION;
            }
            n = snprintf(out_buf, out_size, "%u%c %s",
                         (unsigned int)atom->u.class_section.count,
                         atom->u.class_section.class_letter,
                         sec);
            break;
        }

        case JTTY_ATOM_EXCH_NUM_TIME: {
            unsigned int hh = atom->u.exch_num_time.minute_of_day / 60U;
            unsigned int mm = atom->u.exch_num_time.minute_of_day % 60U;
            n = snprintf(out_buf, out_size, "%s%03u %02u%02u",
                         atom->u.exch_num_time.role ? "599 " : "",
                         (unsigned int)atom->u.exch_num_time.serial,
                         hh, mm);
            break;
        }

        case JTTY_ATOM_CONTROL: {
            const char *phrase = jtty_control_phrase_name(atom->u.control.phrase_id);
            if (!phrase) {
                return JTTY_ERR_INVALID_PHRASE;
            }
            n = snprintf(out_buf, out_size, "%s", phrase);
            break;
        }

        case JTTY_ATOM_GRID4:
            n = snprintf(out_buf, out_size, "%s%s",
                         atom->u.grid4.role ? "599 " : "",
                         atom->u.grid4.grid);
            break;

        case JTTY_ATOM_TEXT5:
            if (out_size < 6) {
                return JTTY_ERR_BUFFER_TOO_SMALL;
            }
            memcpy(out_buf, atom->u.text5.chars, 5);
            out_buf[5] = '\0';
            return JTTY_OK;

        default:
            return JTTY_ERR_INVALID_ARG;
    }

    if (n < 0 || (size_t)n >= out_size) {
        return JTTY_ERR_BUFFER_TOO_SMALL;
    }
    return JTTY_OK;
}

void jtty_format_frame_bits(uint64_t frame, char out_bits[35]) {
    if (!out_bits) {
        return;
    }
    for (int i = 0; i < 34; ++i) {
        out_bits[i] = ((frame >> (33 - i)) & 1ULL) ? '1' : '0';
    }
    out_bits[34] = '\0';
}

/* ---- Atom Sequences & Streaming Receiver ---- */

jtty_err_t jtty_encode_atoms(const jtty_atom_t *atoms, size_t count,
                             uint64_t *out_frames, size_t max_frames) {
    if (!atoms || !out_frames || count == 0) {
        return JTTY_ERR_INVALID_ARG;
    }
    if (count > max_frames) {
        return JTTY_ERR_BUFFER_TOO_SMALL;
    }
    for (size_t i = 0; i < count; ++i) {
        jtty_atom_t a = atoms[i];
        a.eom = (i + 1 == count);
        jtty_err_t err = jtty_encode_frame(&a, &out_frames[i]);
        if (err != JTTY_OK) {
            return err;
        }
    }
    return JTTY_OK;
}

void jtty_rx_init(jtty_rx_t *rx) {
    if (!rx) {
        return;
    }
    memset(rx, 0, sizeof(*rx));
}

static void rx_append_bounded(jtty_rx_t *rx, const char *s, size_t n) {
    for (size_t i = 0; i < n && rx->len < JTTY_MAX_TEXT_LEN; ++i) {
        rx->buf[rx->len++] = s[i];
    }
    rx->buf[rx->len] = '\0';
}

jtty_err_t jtty_rx_feed(jtty_rx_t *rx, uint64_t frame,
                        char *out_msg, size_t out_size, bool *out_complete) {
    if (!rx) {
        return JTTY_ERR_INVALID_ARG;
    }
    if (out_complete) {
        *out_complete = false;
    }

    /* Validate completely before modifying receiver state */
    jtty_atom_t atom;
    jtty_err_t err = jtty_decode_frame(frame, &atom);
    if (err != JTTY_OK) {
        return err;
    }

    char rendered[32];
    err = jtty_render_atom(&atom, rendered, sizeof(rendered));
    if (err != JTTY_OK) {
        return err;
    }

    if (rx->complete) {
        /* Start a new message */
        jtty_rx_init(rx);
    }

    rx->active = true;
    size_t rlen = strlen(rendered);
    rx_append_bounded(rx, rendered, rlen);
    if (atom.type != JTTY_ATOM_TEXT5) {
        /* Structured atoms supply one implicit trailing space */
        rx_append_bounded(rx, " ", 1);
    }

    if (atom.eom) {
        /* Final trailing space or TEXT5 padding is not part of the displayed message */
        while (rx->len > 0 && rx->buf[rx->len - 1] == ' ') {
            --rx->len;
        }
        rx->buf[rx->len] = '\0';
        rx->complete = true;
        if (out_complete) {
            *out_complete = true;
        }
        if (out_msg) {
            if (rx->len + 1 > out_size) {
                return JTTY_ERR_BUFFER_TOO_SMALL;
            }
            memcpy(out_msg, rx->buf, rx->len + 1);
        }
    }
    return JTTY_OK;
}

jtty_err_t jtty_decode_frames(const uint64_t *frames, size_t count,
                              char *out_msg, size_t out_size) {
    if (!frames || count == 0 || !out_msg || out_size == 0) {
        return JTTY_ERR_INVALID_ARG;
    }

    jtty_rx_t rx;
    jtty_rx_init(&rx);

    for (size_t i = 0; i < count; ++i) {
        jtty_atom_t atom;
        jtty_err_t err = jtty_decode_frame(frames[i], &atom);
        if (err != JTTY_OK) {
            return err;
        }
        char rendered[32];
        err = jtty_render_atom(&atom, rendered, sizeof(rendered));
        if (err != JTTY_OK) {
            return err;
        }
        rx_append_bounded(&rx, rendered, strlen(rendered));
        if (atom.type != JTTY_ATOM_TEXT5) {
            rx_append_bounded(&rx, " ", 1);
        }
    }

    while (rx.len > 0 && rx.buf[rx.len - 1] == ' ') {
        --rx.len;
    }
    rx.buf[rx.len] = '\0';

    if (rx.len + 1 > out_size) {
        return JTTY_ERR_BUFFER_TOO_SMALL;
    }
    memcpy(out_msg, rx.buf, rx.len + 1);
    return JTTY_OK;
}

/* ---- Normalization & Automatic Text Packing ---- */

jtty_err_t jtty_normalize_text(const char *input, char *out_norm, size_t out_size) {
    return fold_and_collapse_spaces(input, JTTY_MAX_TEXT_LEN, out_norm, out_size, true);
}

typedef struct {
    size_t start;
    size_t len;
} token_span_t;

static size_t split_tokens(const char *text, token_span_t *tokens, size_t max_tokens) {
    size_t n = 0;
    size_t i = 0;
    while (text[i] != '\0') {
        while (text[i] == ' ') {
            ++i;
        }
        if (text[i] == '\0') {
            break;
        }
        size_t start = i;
        while (text[i] != '\0' && text[i] != ' ') {
            ++i;
        }
        if (n < max_tokens) {
            tokens[n].start = start;
            tokens[n].len = i - start;
            ++n;
        }
    }
    return n;
}

static bool token_eq(const char *text, token_span_t tok, const char *lit) {
    size_t llen = strlen(lit);
    return tok.len == llen && memcmp(text + tok.start, lit, llen) == 0;
}

static jtty_err_t canonicalize_rtty_roundup(const char *norm, char *out_canon, size_t out_size) {
    token_span_t toks[JTTY_MAX_TEXT_LEN];
    size_t ntok = split_tokens(norm, toks, JTTY_MAX_TEXT_LEN);

    char buf[256];
    size_t w = 0;

    for (size_t i = 0; i < ntok; ++i) {
        if (i > 0) {
            if (w + 1 >= sizeof(buf)) {
                return JTTY_ERR_TOO_LONG;
            }
            buf[w++] = ' ';
        }
        bool canonicalized = false;
        if (i > 0 && token_eq(norm, toks[i - 1], "599")) {
            uint32_t val = 0;
            if (parse_u32_digits(norm + toks[i].start, toks[i].len, 131071U, true, &val) == JTTY_OK) {
                char numbuf[16];
                int n = snprintf(numbuf, sizeof(numbuf), "%03u", val);
                if (n > 0 && w + (size_t)n < sizeof(buf)) {
                    memcpy(buf + w, numbuf, (size_t)n);
                    w += (size_t)n;
                    canonicalized = true;
                }
            }
        }
        if (!canonicalized) {
            if (w + toks[i].len >= sizeof(buf)) {
                return JTTY_ERR_TOO_LONG;
            }
            memcpy(buf + w, norm + toks[i].start, toks[i].len);
            w += toks[i].len;
        }
    }
    buf[w] = '\0';

    if (w > JTTY_MAX_TEXT_LEN) {
        return JTTY_ERR_TOO_LONG;
    }
    if (w + 1 > out_size) {
        return JTTY_ERR_BUFFER_TOO_SMALL;
    }
    memcpy(out_canon, buf, w + 1);
    return JTTY_OK;
}

/* Parse "<count><class> <section>" into a CLASS_SECTION atom */
static jtty_err_t parse_class_section_tokens(const char *text, token_span_t t0, token_span_t t1,
                                             jtty_atom_t *out_atom) {
    if (t0.len < 2 || t0.len > 3 || t1.len < 2 || t1.len > 3) {
        return JTTY_ERR_INVALID_EXCHANGE;
    }
    char cls = text[t0.start + t0.len - 1];
    if (cls < 'A' || cls > 'F') {
        return JTTY_ERR_INVALID_EXCHANGE;
    }
    uint32_t count = 0;
    if (parse_u32_digits(text + t0.start, t0.len - 1, 32U, false, &count) != JTTY_OK ||
        count < 1U || count > 32U) {
        return JTTY_ERR_INVALID_EXCHANGE;
    }
    char sec[4];
    memcpy(sec, text + t1.start, t1.len);
    sec[t1.len] = '\0';
    uint8_t sec_id = jtty_arrl_section_lookup(sec);
    if (sec_id == 0U) {
        return JTTY_ERR_INVALID_SECTION;
    }

    memset(out_atom, 0, sizeof(*out_atom));
    out_atom->type = JTTY_ATOM_CLASS_SECTION;
    out_atom->u.class_section.count = (uint8_t)count;
    out_atom->u.class_section.class_letter = cls;
    out_atom->u.class_section.section_id = sec_id;
    return JTTY_OK;
}

typedef struct {
    uint8_t i2;
    uint8_t fam_or_n2;
    uint8_t kind_or_sub;
    uint8_t role;
} atom_rank_t;

static atom_rank_t atom_tie_rank(const jtty_atom_t *a) {
    atom_rank_t r = {3, 0, 0, 0};
    switch (a->type) {
        case JTTY_ATOM_CALL:
            r.i2 = (a->u.call.action >= JTTY_CALL_AGN) ? 1 : 0;
            r.fam_or_n2 = (a->u.call.action >= JTTY_CALL_AGN)
                              ? (uint8_t)(a->u.call.action - JTTY_CALL_AGN)
                              : (uint8_t)a->u.call.action;
            r.kind_or_sub = 0;
            r.role = 0;
            break;
        case JTTY_ATOM_EXCH_NUM:
            r.i2 = 2; r.fam_or_n2 = 0;
            r.kind_or_sub = (uint8_t)a->u.exch_num.kind;
            r.role = a->u.exch_num.role;
            break;
        case JTTY_ATOM_EXCH_LOC:
            r.i2 = 2; r.fam_or_n2 = 1;
            r.kind_or_sub = (uint8_t)a->u.exch_loc.kind;
            r.role = a->u.exch_loc.role;
            break;
        case JTTY_ATOM_ZONE_LOC3:
            r.i2 = 2; r.fam_or_n2 = 2; r.kind_or_sub = 0; r.role = 1;
            break;
        case JTTY_ATOM_CLASS_SECTION:
            r.i2 = 2; r.fam_or_n2 = 2; r.kind_or_sub = 1; r.role = 0;
            break;
        case JTTY_ATOM_EXCH_NUM_TIME:
            r.i2 = 2; r.fam_or_n2 = 3; r.kind_or_sub = 0;
            r.role = a->u.exch_num_time.role;
            break;
        case JTTY_ATOM_CONTROL:
            r.i2 = 2; r.fam_or_n2 = 4; r.kind_or_sub = 0;
            r.role = a->u.control.phrase_id;
            break;
        case JTTY_ATOM_GRID4:
            r.i2 = 2; r.fam_or_n2 = 4; r.kind_or_sub = 1;
            r.role = a->u.grid4.role;
            break;
        case JTTY_ATOM_TEXT5:
            r.i2 = 3; r.fam_or_n2 = 0; r.kind_or_sub = 0; r.role = 0;
            break;
    }
    return r;
}

static int compare_atom_rank(atom_rank_t a, atom_rank_t b) {
    if (a.i2 != b.i2) return (a.i2 < b.i2) ? -1 : 1;
    if (a.fam_or_n2 != b.fam_or_n2) return (a.fam_or_n2 < b.fam_or_n2) ? -1 : 1;
    if (a.kind_or_sub != b.kind_or_sub) return (a.kind_or_sub < b.kind_or_sub) ? -1 : 1;
    if (a.role != b.role) return (a.role < b.role) ? -1 : 1;
    return 0;
}

typedef struct {
    int cost;
    size_t next_pos;
    jtty_atom_t atom;
    bool valid;
} dp_choice_t;

static bool is_better_choice(const dp_choice_t *cand, const dp_choice_t *best, size_t pos) {
    if (!best->valid) {
        return true;
    }
    if (cand->cost != best->cost) {
        return cand->cost < best->cost;
    }
    bool cand_struct = (cand->atom.type != JTTY_ATOM_TEXT5);
    bool best_struct = (best->atom.type != JTTY_ATOM_TEXT5);
    if (cand_struct != best_struct) {
        return cand_struct; /* Prefer structured atom over TEXT5 */
    }
    size_t cand_span = cand->next_pos - pos;
    size_t best_span = best->next_pos - pos;
    if (cand_span != best_span) {
        return cand_span > best_span; /* Longest consumed span */
    }
    return compare_atom_rank(atom_tie_rank(&cand->atom), atom_tie_rank(&best->atom)) < 0;
}

/* Validate candidate codec round-trip and exact span rendering, then relax DP state. */
static void try_structured_candidate(const char *text, size_t text_len, size_t pos,
                                     size_t span_len, const jtty_atom_t *cand_atom,
                                     const dp_choice_t *dp, dp_choice_t *best) {
    uint64_t frame = 0;
    if (jtty_encode_frame(cand_atom, &frame) != JTTY_OK) {
        return;
    }
    jtty_atom_t decoded;
    if (jtty_decode_frame(frame, &decoded) != JTTY_OK) {
        return;
    }
    char rendered[32];
    if (jtty_render_atom(&decoded, rendered, sizeof(rendered)) != JTTY_OK) {
        return;
    }
    if (strlen(rendered) != span_len || memcmp(rendered, text + pos, span_len) != 0) {
        return;
    }

    size_t next_pos = (pos + span_len < text_len) ? (pos + span_len + 1) : text_len;
    if (!dp[next_pos].valid) {
        return;
    }

    dp_choice_t choice;
    choice.cost = 1 + dp[next_pos].cost;
    choice.next_pos = next_pos;
    choice.atom = *cand_atom;
    choice.valid = true;

    if (is_better_choice(&choice, best, pos)) {
        *best = choice;
    }
}

static void make_call_atom(jtty_call_action_t action, const char *s, size_t len, jtty_atom_t *out) {
    memset(out, 0, sizeof(*out));
    out->type = JTTY_ATOM_CALL;
    out->u.call.action = action;
    if (len < sizeof(out->u.call.call)) {
        memcpy(out->u.call.call, s, len);
        out->u.call.call[len] = '\0';
    }
}

jtty_err_t jtty_pack_text(const char *input, jtty_profile_t profile,
                          uint64_t *out_frames, size_t max_frames, size_t *out_count,
                          char *out_canonical, size_t canonical_size) {
    if (!input || !out_frames || !out_count) {
        return JTTY_ERR_INVALID_ARG;
    }
    if (profile != JTTY_PROFILE_UNKNOWN &&
        profile != JTTY_PROFILE_FIELD_DAY &&
        profile != JTTY_PROFILE_RTTY_ROUNDUP) {
        return JTTY_ERR_INVALID_ARG;
    }

    char norm[JTTY_MAX_TEXT_LEN + 1];
    jtty_err_t err = jtty_normalize_text(input, norm, sizeof(norm));
    if (err != JTTY_OK) {
        return err;
    }
    if (norm[0] == '\0') {
        return JTTY_ERR_EMPTY;
    }

    char text[JTTY_MAX_TEXT_LEN + 1];
    if (profile == JTTY_PROFILE_RTTY_ROUNDUP) {
        err = canonicalize_rtty_roundup(norm, text, sizeof(text));
        if (err != JTTY_OK) {
            return err;
        }
    } else {
        strcpy(text, norm);
    }

    size_t text_len = strlen(text);
    if (out_canonical) {
        if (text_len + 1 > canonical_size) {
            return JTTY_ERR_BUFFER_TOO_SMALL;
        }
        memcpy(out_canonical, text, text_len + 1);
    }

    token_span_t toks[JTTY_MAX_TEXT_LEN];
    size_t ntok = split_tokens(text, toks, JTTY_MAX_TEXT_LEN);

    /* Map character offset -> token index (-1 if not a token start) */
    int tok_at[JTTY_MAX_TEXT_LEN + 1];
    for (size_t i = 0; i <= text_len; ++i) {
        tok_at[i] = -1;
    }
    for (size_t t = 0; t < ntok; ++t) {
        tok_at[toks[t].start] = (int)t;
    }

    dp_choice_t dp[JTTY_MAX_TEXT_LEN + 1];
    memset(dp, 0, sizeof(dp));
    dp[text_len].cost = 0;
    dp[text_len].next_pos = text_len;
    dp[text_len].valid = true;

    for (size_t pos = text_len; pos-- > 0; ) {
        dp_choice_t best;
        memset(&best, 0, sizeof(best));

        /* 1. TEXT5 fallback: interior consumes exactly 5 chars; only final may be padded */
        {
            size_t next_pos = (pos + 5 <= text_len) ? (pos + 5) : text_len;
            if (dp[next_pos].valid) {
                dp_choice_t tc;
                memset(&tc, 0, sizeof(tc));
                tc.cost = 1 + dp[next_pos].cost;
                tc.next_pos = next_pos;
                tc.valid = true;
                tc.atom.type = JTTY_ATOM_TEXT5;
                for (size_t k = 0; k < 5; ++k) {
                    tc.atom.u.text5.chars[k] = (pos + k < text_len) ? text[pos + k] : ' ';
                }
                tc.atom.u.text5.chars[5] = '\0';
                if (is_better_choice(&tc, &best, pos)) {
                    best = tc;
                }
            }
        }

        /* 2. Structured candidates at complete token boundaries */
        int ti = tok_at[pos];
        if (ti >= 0) {
            size_t t = (size_t)ti;
            token_span_t t0 = toks[t];

            /* ---- Call28 forms ---- */
            /* 0.1: <call> */
            if (t0.len >= 3 && t0.len <= 7) {
                jtty_atom_t a;
                make_call_atom(JTTY_CALL_ONLY, text + t0.start, t0.len, &a);
                try_structured_candidate(text, text_len, pos, t0.len, &a, dp, &best);
            }
            if (t + 1 < ntok) {
                token_span_t t1 = toks[t + 1];
                size_t span2 = (t1.start + t1.len) - pos;
                /* 0.3: <call> TU */
                if (t0.len >= 3 && t0.len <= 7 && token_eq(text, t1, "TU")) {
                    jtty_atom_t a;
                    make_call_atom(JTTY_CALL_TU, text + t0.start, t0.len, &a);
                    try_structured_candidate(text, text_len, pos, span2, &a, dp, &best);
                }
                /* 1.0: <call> AGN? */
                if (t0.len >= 3 && t0.len <= 7 && token_eq(text, t1, "AGN?")) {
                    jtty_atom_t a;
                    make_call_atom(JTTY_CALL_AGN, text + t0.start, t0.len, &a);
                    try_structured_candidate(text, text_len, pos, span2, &a, dp, &best);
                }
            }
            if (t + 2 < ntok) {
                token_span_t t1 = toks[t + 1];
                token_span_t t2 = toks[t + 2];
                size_t span3 = (t2.start + t2.len) - pos;
                /* 0.0: CQ <call> CQ */
                if (token_eq(text, t0, "CQ") && t1.len >= 3 && t1.len <= 7 &&
                    token_eq(text, t2, "CQ")) {
                    jtty_atom_t a;
                    make_call_atom(JTTY_CALL_CQ, text + t1.start, t1.len, &a);
                    try_structured_candidate(text, text_len, pos, span3, &a, dp, &best);
                }
                /* 0.2: TU <call> CQ */
                if (token_eq(text, t0, "TU") && t1.len >= 3 && t1.len <= 7 &&
                    token_eq(text, t2, "CQ")) {
                    jtty_atom_t a;
                    make_call_atom(JTTY_CALL_TU_CQ, text + t1.start, t1.len, &a);
                    try_structured_candidate(text, text_len, pos, span3, &a, dp, &best);
                }
                /* 1.1: TU NOW <call> */
                if (token_eq(text, t0, "TU") && token_eq(text, t1, "NOW") &&
                    t2.len >= 3 && t2.len <= 7) {
                    jtty_atom_t a;
                    make_call_atom(JTTY_CALL_TU_NOW, text + t2.start, t2.len, &a);
                    try_structured_candidate(text, text_len, pos, span3, &a, dp, &best);
                }
            }

            /* ---- Registered CONTROL phrases (1-token and 2-token) ---- */
            if (t0.len < 16) {
                char p1[16];
                memcpy(p1, text + t0.start, t0.len);
                p1[t0.len] = '\0';
                int pid = jtty_control_phrase_lookup(p1);
                if (pid >= 0) {
                    jtty_atom_t a;
                    memset(&a, 0, sizeof(a));
                    a.type = JTTY_ATOM_CONTROL;
                    a.u.control.phrase_id = (uint8_t)pid;
                    try_structured_candidate(text, text_len, pos, t0.len, &a, dp, &best);
                }
            }
            if (t + 1 < ntok) {
                token_span_t t1 = toks[t + 1];
                size_t span2 = (t1.start + t1.len) - pos;
                if (span2 < 16) {
                    char p2[16];
                    memcpy(p2, text + pos, span2);
                    p2[span2] = '\0';
                    int pid = jtty_control_phrase_lookup(p2);
                    if (pid >= 0) {
                        jtty_atom_t a;
                        memset(&a, 0, sizeof(a));
                        a.type = JTTY_ATOM_CONTROL;
                        a.u.control.phrase_id = (uint8_t)pid;
                        try_structured_candidate(text, text_len, pos, span2, &a, dp, &best);
                    }
                }
            }

            /* ---- Field-only GENERIC_NUMERIC ---- */
            {
                uint32_t val = 0;
                if (parse_u32_digits(text + t0.start, t0.len, 131071U, false, &val) == JTTY_OK) {
                    jtty_atom_t a;
                    memset(&a, 0, sizeof(a));
                    a.type = JTTY_ATOM_EXCH_NUM;
                    a.u.exch_num.role = 0;
                    a.u.exch_num.kind = JTTY_NUM_GENERIC_NUMERIC;
                    a.u.exch_num.value = val;
                    try_structured_candidate(text, text_len, pos, t0.len, &a, dp, &best);
                }
            }

            /* ---- Field-only GRID4 ---- */
            if (t0.len == 4) {
                jtty_atom_t a;
                memset(&a, 0, sizeof(a));
                a.type = JTTY_ATOM_GRID4;
                a.u.grid4.role = 0;
                memcpy(a.u.grid4.grid, text + t0.start, 4);
                a.u.grid4.grid[4] = '\0';
                try_structured_candidate(text, text_len, pos, 4, &a, dp, &best);
            }

            /* ---- Two-token "599 <...>" candidates ---- */
            if (t + 1 < ntok && token_eq(text, t0, "599")) {
                token_span_t t1 = toks[t + 1];
                size_t span2 = (t1.start + t1.len) - pos;

                /* Full GENERIC_NUMERIC (canonical unsigned decimal) */
                uint32_t val = 0;
                if (parse_u32_digits(text + t1.start, t1.len, 131071U, false, &val) == JTTY_OK) {
                    jtty_atom_t a;
                    memset(&a, 0, sizeof(a));
                    a.type = JTTY_ATOM_EXCH_NUM;
                    a.u.exch_num.role = 1;
                    a.u.exch_num.kind = JTTY_NUM_GENERIC_NUMERIC;
                    a.u.exch_num.value = val;
                    try_structured_candidate(text, text_len, pos, span2, &a, dp, &best);
                }

                /* RTTY Roundup: full SERIAL (exact-render check handles >=3 digits) */
                if (profile == JTTY_PROFILE_RTTY_ROUNDUP) {
                    uint32_t sval = 0;
                    if (parse_u32_digits(text + t1.start, t1.len, 131071U, true, &sval) == JTTY_OK) {
                        jtty_atom_t a;
                        memset(&a, 0, sizeof(a));
                        a.type = JTTY_ATOM_EXCH_NUM;
                        a.u.exch_num.role = 1;
                        a.u.exch_num.kind = JTTY_NUM_SERIAL;
                        a.u.exch_num.value = sval;
                        try_structured_candidate(text, text_len, pos, span2, &a, dp, &best);
                    }
                }

                /* Full GENERIC_QTH (and STATE_PROVINCE under RTTY Roundup) */
                if (t1.len == 2 || t1.len == 3) {
                    char loc[4];
                    memcpy(loc, text + t1.start, t1.len);
                    loc[t1.len] = '\0';
                    if (token_has_letter(loc)) {
                        jtty_atom_t a;
                        memset(&a, 0, sizeof(a));
                        a.type = JTTY_ATOM_EXCH_LOC;
                        a.u.exch_loc.role = 1;
                        a.u.exch_loc.kind = JTTY_LOC_GENERIC_QTH;
                        memcpy(a.u.exch_loc.token, loc, t1.len + 1);
                        try_structured_candidate(text, text_len, pos, span2, &a, dp, &best);

                        if (profile == JTTY_PROFILE_RTTY_ROUNDUP) {
                            a.u.exch_loc.kind = JTTY_LOC_STATE_PROVINCE;
                            try_structured_candidate(text, text_len, pos, span2, &a, dp, &best);
                        }
                    }
                }

                /* Full GRID4 */
                if (t1.len == 4) {
                    jtty_atom_t a;
                    memset(&a, 0, sizeof(a));
                    a.type = JTTY_ATOM_GRID4;
                    a.u.grid4.role = 1;
                    memcpy(a.u.grid4.grid, text + t1.start, 4);
                    a.u.grid4.grid[4] = '\0';
                    try_structured_candidate(text, text_len, pos, span2, &a, dp, &best);
                }
            }

            /* ---- Canonical CLASS_SECTION (2 tokens) ---- */
            if (t + 1 < ntok) {
                token_span_t t1 = toks[t + 1];
                size_t span2 = (t1.start + t1.len) - pos;
                jtty_atom_t a;
                if (parse_class_section_tokens(text, t0, t1, &a) == JTTY_OK) {
                    try_structured_candidate(text, text_len, pos, span2, &a, dp, &best);
                }
            }
        }

        dp[pos] = best;
    }

    /* Reconstruct optimal atom sequence */
    jtty_atom_t atoms[JTTY_MAX_FRAMES];
    size_t count = 0;
    size_t pos = 0;
    while (pos < text_len) {
        if (!dp[pos].valid || count >= JTTY_MAX_FRAMES) {
            return JTTY_ERR_INVALID_FRAME;
        }
        atoms[count++] = dp[pos].atom;
        pos = dp[pos].next_pos;
    }

    if (count > max_frames) {
        return JTTY_ERR_BUFFER_TOO_SMALL;
    }

    err = jtty_encode_atoms(atoms, count, out_frames, max_frames);
    if (err != JTTY_OK) {
        return err;
    }
    *out_count = count;
    return JTTY_OK;
}

/* ---- Shared Native Exchange Compiler (%E and Tagged N1MM) ---- */

static jtty_err_t parse_native_call(const char *raw, char out_call[8]) {
    if (!raw || strlen(raw) > 31) {
        return JTTY_ERR_INVALID_CALL;
    }
    char norm[32];
    if (fold_and_collapse_spaces(raw, 0, norm, sizeof(norm), false) != JTTY_OK) {
        return JTTY_ERR_INVALID_CALL;
    }
    if (norm[0] == '\0' || strchr(norm, ' ') != NULL) {
        return JTTY_ERR_INVALID_CALL;
    }
    uint32_t call28 = 0;
    if (jtty_pack28(norm, &call28) != JTTY_OK) {
        return JTTY_ERR_INVALID_CALL;
    }
    strcpy(out_call, norm);
    return JTTY_OK;
}

static jtty_err_t parse_native_grid(const char *raw, char out_grid[5]) {
    if (!raw || strlen(raw) > 15) {
        return JTTY_ERR_INVALID_GRID;
    }
    char norm[16];
    if (fold_and_collapse_spaces(raw, 0, norm, sizeof(norm), false) != JTTY_OK) {
        return JTTY_ERR_INVALID_GRID;
    }
    uint16_t code = 0;
    if (jtty_grid4_encode(norm, &code) != JTTY_OK) {
        return JTTY_ERR_INVALID_GRID;
    }
    strcpy(out_grid, norm);
    return JTTY_OK;
}

/* Parses an exchange string under profile rules into a full-exchange atom.
 * allow_sentinels is true for native %E (allows "#" and optional RTTY "DX" serial sentinel),
 * and false for tagged N1MM (already expanded: RTTY "DX" is a 2-letter location, "#" invalid). */
static jtty_err_t parse_profile_exchange(const char *raw_exch, jtty_profile_t profile,
                                         bool allow_sentinels,
                                         bool has_serial_num, uint32_t serial_num,
                                         bool rtty_dx_is_serial,
                                         jtty_atom_t *out_atom) {
    if (!out_atom) {
        return JTTY_ERR_INVALID_ARG;
    }

    char norm[64];
    norm[0] = '\0';
    if (raw_exch) {
        if (strlen(raw_exch) >= sizeof(norm) ||
            fold_and_collapse_spaces(raw_exch, 0, norm, sizeof(norm), false) != JTTY_OK) {
            return JTTY_ERR_INVALID_EXCHANGE;
        }
    }

    memset(out_atom, 0, sizeof(*out_atom));

    if (profile == JTTY_PROFILE_UNKNOWN) {
        /* Default profile accepts a decimal serial (0..131071) */
        if (allow_sentinels && (norm[0] == '\0' || strcmp(norm, "#") == 0)) {
            if (!has_serial_num || serial_num > 131071U) {
                return JTTY_ERR_INVALID_EXCHANGE;
            }
            out_atom->type = JTTY_ATOM_EXCH_NUM;
            out_atom->u.exch_num.role = 1;
            out_atom->u.exch_num.kind = JTTY_NUM_SERIAL;
            out_atom->u.exch_num.value = serial_num;
            return JTTY_OK;
        }
        uint32_t val = 0;
        if (parse_u32_digits(norm, strlen(norm), 131071U, true, &val) != JTTY_OK) {
            return JTTY_ERR_INVALID_EXCHANGE;
        }
        out_atom->type = JTTY_ATOM_EXCH_NUM;
        out_atom->u.exch_num.role = 1;
        out_atom->u.exch_num.kind = JTTY_NUM_SERIAL;
        out_atom->u.exch_num.value = val;
        return JTTY_OK;
    }

    if (profile == JTTY_PROFILE_FIELD_DAY) {
        token_span_t toks[4];
        size_t ntok = split_tokens(norm, toks, 4);
        if (ntok != 2) {
            return JTTY_ERR_INVALID_EXCHANGE;
        }
        return parse_class_section_tokens(norm, toks[0], toks[1], out_atom);
    }

    if (profile == JTTY_PROFILE_RTTY_ROUNDUP) {
        if (allow_sentinels &&
            (strcmp(norm, "#") == 0 || (rtty_dx_is_serial && strcmp(norm, "DX") == 0))) {
            if (!has_serial_num || serial_num > 131071U) {
                return JTTY_ERR_INVALID_EXCHANGE;
            }
            out_atom->type = JTTY_ATOM_EXCH_NUM;
            out_atom->u.exch_num.role = 1;
            out_atom->u.exch_num.kind = JTTY_NUM_SERIAL;
            out_atom->u.exch_num.value = serial_num;
            return JTTY_OK;
        }

        if (norm[0] == '\0' || strchr(norm, ' ') != NULL) {
            return JTTY_ERR_INVALID_EXCHANGE;
        }

        /* Decimal SERIAL */
        uint32_t val = 0;
        if (parse_u32_digits(norm, strlen(norm), 131071U, true, &val) == JTTY_OK) {
            out_atom->type = JTTY_ATOM_EXCH_NUM;
            out_atom->u.exch_num.role = 1;
            out_atom->u.exch_num.kind = JTTY_NUM_SERIAL;
            out_atom->u.exch_num.value = val;
            return JTTY_OK;
        }

        /* Canonical 2- or 3-char STATE_PROVINCE containing at least one letter */
        uint8_t len1 = 0;
        uint16_t tok16 = 0;
        if (token_has_letter(norm) && jtty_base36_encode(norm, &len1, &tok16) == JTTY_OK) {
            out_atom->type = JTTY_ATOM_EXCH_LOC;
            out_atom->u.exch_loc.role = 1;
            out_atom->u.exch_loc.kind = JTTY_LOC_STATE_PROVINCE;
            strcpy(out_atom->u.exch_loc.token, norm);
            return JTTY_OK;
        }
        return JTTY_ERR_INVALID_EXCHANGE;
    }

    return JTTY_ERR_INVALID_ARG;
}

/* ---- Native Function Keys (NativeMacro Contract) ---- */

bool jtty_migrate_legacy_template(const char *tmpl, char *out_migrated, size_t out_size) {
    if (!tmpl || !out_migrated || out_size == 0) {
        return false;
    }
    char norm[128];
    if (fold_and_collapse_spaces(tmpl, 127, norm, sizeof(norm), false) != JTTY_OK) {
        return false;
    }
    const char *replacement = NULL;
    if (strcmp(norm, "%H 599 %N") == 0) {
        replacement = "%H %E";
    } else if (strcmp(norm, "TU NOW %Q 599 %N") == 0) {
        replacement = "TU NOW %Q %E";
    } else if (strcmp(norm, "599 %N") == 0) {
        replacement = "%E";
    }
    if (!replacement) {
        return false;
    }
    if (strlen(replacement) + 1 > out_size) {
        return false;
    }
    strcpy(out_migrated, replacement);
    return true;
}

static jtty_err_t finalize_native_atoms(const jtty_atom_t *atoms, size_t count,
                                        uint64_t *out_frames, size_t max_frames, size_t *out_count,
                                        char *out_rendered, size_t rendered_size) {
    if (count > max_frames) {
        return JTTY_ERR_BUFFER_TOO_SMALL;
    }
    jtty_err_t err = jtty_encode_atoms(atoms, count, out_frames, max_frames);
    if (err != JTTY_OK) {
        return err;
    }
    *out_count = count;
    if (out_rendered) {
        err = jtty_decode_frames(out_frames, count, out_rendered, rendered_size);
        if (err != JTTY_OK) {
            return err;
        }
    }
    return JTTY_OK;
}

static void append_str_bounded(char *dst, size_t dst_size, size_t *w, const char *src) {
    if (!src) {
        return;
    }
    while (*src && *w + 1 < dst_size) {
        dst[(*w)++] = *src++;
    }
    dst[*w] = '\0';
}

static void expand_custom_template(const char *tmpl, const jtty_macro_ctx_t *ctx,
                                   char *out_buf, size_t out_size) {
    size_t w = 0;
    out_buf[0] = '\0';
    for (size_t i = 0; tmpl[i] != '\0' && w + 1 < out_size; ++i) {
        if (tmpl[i] == '%' && tmpl[i + 1] != '\0') {
            char p = to_ascii_upper(tmpl[i + 1]);
            bool handled = true;
            switch (p) {
                case 'M': append_str_bounded(out_buf, out_size, &w, ctx->my_call); break;
                case 'H': append_str_bounded(out_buf, out_size, &w, ctx->his_call); break;
                case 'Q': append_str_bounded(out_buf, out_size, &w, ctx->queue_call); break;
                case 'G': append_str_bounded(out_buf, out_size, &w, ctx->my_grid); break;
                case 'N':
                    if (ctx->has_serial_num) {
                        char sbuf[16];
                        snprintf(sbuf, sizeof(sbuf), "%03u", (unsigned int)ctx->serial_num);
                        append_str_bounded(out_buf, out_size, &w, sbuf);
                    }
                    break;
                case 'E': {
                    jtty_atom_t exch;
                    if (parse_profile_exchange(ctx->exchange, ctx->profile, true,
                                               ctx->has_serial_num, ctx->serial_num,
                                               ctx->rtty_dx_is_serial, &exch) == JTTY_OK) {
                        char rbuf[32];
                        if (jtty_render_atom(&exch, rbuf, sizeof(rbuf)) == JTTY_OK) {
                            append_str_bounded(out_buf, out_size, &w, rbuf);
                            break;
                        }
                    }
                    append_str_bounded(out_buf, out_size, &w, ctx->exchange);
                    break;
                }
                default:
                    handled = false;
                    break;
            }
            if (handled) {
                ++i;
                continue;
            }
        }
        out_buf[w++] = tmpl[i];
        out_buf[w] = '\0';
    }
}

jtty_err_t jtty_compile_native_macro(const char *tmpl, const jtty_macro_ctx_t *ctx,
                                     uint64_t *out_frames, size_t max_frames, size_t *out_count,
                                     char *out_rendered, size_t rendered_size) {
    if (!tmpl || !ctx || !out_frames || !out_count) {
        return JTTY_ERR_INVALID_ARG;
    }

    char norm[128];
    jtty_err_t err = fold_and_collapse_spaces(tmpl, 127, norm, sizeof(norm), false);
    if (err != JTTY_OK) {
        return err;
    }
    if (norm[0] == '\0') {
        return JTTY_ERR_EMPTY;
    }

    /* Migrate superseded exact defaults to their %E forms */
    char migrated[64];
    if (jtty_migrate_legacy_template(norm, migrated, sizeof(migrated))) {
        strcpy(norm, migrated);
    }

    jtty_atom_t atoms[2];
    memset(atoms, 0, sizeof(atoms));
    size_t count = 0;

    /* Exact registered CONTROL phrases */
    int ctrl_id = jtty_control_phrase_lookup(norm);
    if (ctrl_id >= 0) {
        atoms[0].type = JTTY_ATOM_CONTROL;
        atoms[0].u.control.phrase_id = (uint8_t)ctrl_id;
        return finalize_native_atoms(atoms, 1, out_frames, max_frames, out_count,
                                     out_rendered, rendered_size);
    }

    /* Shipped F1..F8 native templates & %G / 599 %G */
    if (strcmp(norm, "CQ %M CQ") == 0) {
        atoms[0].type = JTTY_ATOM_CALL;
        atoms[0].u.call.action = JTTY_CALL_CQ;
        err = parse_native_call(ctx->my_call, atoms[0].u.call.call);
        if (err != JTTY_OK) return err;
        count = 1;
    } else if (strcmp(norm, "%H %E") == 0) {
        atoms[0].type = JTTY_ATOM_CALL;
        atoms[0].u.call.action = JTTY_CALL_ONLY;
        err = parse_native_call(ctx->his_call, atoms[0].u.call.call);
        if (err != JTTY_OK) return err;
        err = parse_profile_exchange(ctx->exchange, ctx->profile, true,
                                     ctx->has_serial_num, ctx->serial_num,
                                     ctx->rtty_dx_is_serial, &atoms[1]);
        if (err != JTTY_OK) return err;
        count = 2;
    } else if (strcmp(norm, "%H TU CQ %M CQ") == 0) {
        atoms[0].type = JTTY_ATOM_CALL;
        atoms[0].u.call.action = JTTY_CALL_TU;
        err = parse_native_call(ctx->his_call, atoms[0].u.call.call);
        if (err != JTTY_OK) return err;
        atoms[1].type = JTTY_ATOM_CALL;
        atoms[1].u.call.action = JTTY_CALL_CQ;
        err = parse_native_call(ctx->my_call, atoms[1].u.call.call);
        if (err != JTTY_OK) return err;
        count = 2;
    } else if (strcmp(norm, "%M") == 0) {
        atoms[0].type = JTTY_ATOM_CALL;
        atoms[0].u.call.action = JTTY_CALL_ONLY;
        err = parse_native_call(ctx->my_call, atoms[0].u.call.call);
        if (err != JTTY_OK) return err;
        count = 1;
    } else if (strcmp(norm, "%H") == 0) {
        atoms[0].type = JTTY_ATOM_CALL;
        atoms[0].u.call.action = JTTY_CALL_ONLY;
        err = parse_native_call(ctx->his_call, atoms[0].u.call.call);
        if (err != JTTY_OK) return err;
        count = 1;
    } else if (strcmp(norm, "TU NOW %Q %E") == 0) {
        atoms[0].type = JTTY_ATOM_CALL;
        atoms[0].u.call.action = JTTY_CALL_TU_NOW;
        err = parse_native_call(ctx->queue_call, atoms[0].u.call.call);
        if (err != JTTY_OK) return err;
        err = parse_profile_exchange(ctx->exchange, ctx->profile, true,
                                     ctx->has_serial_num, ctx->serial_num,
                                     ctx->rtty_dx_is_serial, &atoms[1]);
        if (err != JTTY_OK) return err;
        count = 2;
    } else if (strcmp(norm, "%H AGN?") == 0) {
        atoms[0].type = JTTY_ATOM_CALL;
        atoms[0].u.call.action = JTTY_CALL_AGN;
        err = parse_native_call(ctx->his_call, atoms[0].u.call.call);
        if (err != JTTY_OK) return err;
        count = 1;
    } else if (strcmp(norm, "%E") == 0) {
        err = parse_profile_exchange(ctx->exchange, ctx->profile, true,
                                     ctx->has_serial_num, ctx->serial_num,
                                     ctx->rtty_dx_is_serial, &atoms[0]);
        if (err != JTTY_OK) return err;
        count = 1;
    } else if (strcmp(norm, "%G") == 0) {
        atoms[0].type = JTTY_ATOM_GRID4;
        atoms[0].u.grid4.role = 0;
        err = parse_native_grid(ctx->my_grid, atoms[0].u.grid4.grid);
        if (err != JTTY_OK) return err;
        count = 1;
    } else if (strcmp(norm, "599 %G") == 0) {
        atoms[0].type = JTTY_ATOM_GRID4;
        atoms[0].u.grid4.role = 1;
        err = parse_native_grid(ctx->my_grid, atoms[0].u.grid4.grid);
        if (err != JTTY_OK) return err;
        count = 1;
    }

    if (count > 0) {
        return finalize_native_atoms(atoms, count, out_frames, max_frames, out_count,
                                     out_rendered, rendered_size);
    }

    /* Unrecognized customized template: expand placeholders and pack automatically */
    char expanded[256];
    expand_custom_template(tmpl, ctx, expanded, sizeof(expanded));
    return jtty_pack_text(expanded, ctx->profile, out_frames, max_frames, out_count,
                          out_rendered, rendered_size);
}

/* ---- Tagged N1MM TXTEXT Interface ---- */

jtty_err_t jtty_compile_n1mm(const char *txtext, jtty_profile_t profile,
                             uint64_t *out_frames, size_t max_frames, size_t *out_count,
                             char *out_rendered, size_t rendered_size) {
    if (!txtext || !out_frames || !out_count) {
        return JTTY_ERR_INVALID_ARG;
    }

    const char *p = txtext;
    while (*p == ' ') {
        ++p;
    }

    /* Check if leading non-space text starts with "[[JTTY" (case-insensitive) */
    if (ci_strncmp(p, "[[JTTY", 6) != 0) {
        /* Untagged N1MM message -> literal source interface with automatic packing */
        return jtty_pack_text(txtext, profile, out_frames, max_frames, out_count,
                              out_rendered, rendered_size);
    }

    /* Leading JTTY tag detected: must be strictly well-formed, never fall back to literal */
    if (p[6] != ':') {
        return JTTY_ERR_INVALID_TAG;
    }
    const char *act_start = p + 7;
    const char *close = strstr(act_start, "]]");
    if (!close) {
        return JTTY_ERR_INVALID_TAG;
    }

    size_t act_len = (size_t)(close - act_start);
    if (act_len == 0 || act_len >= 32) {
        return JTTY_ERR_INVALID_TAG;
    }
    char action[32];
    for (size_t i = 0; i < act_len; ++i) {
        action[i] = to_ascii_upper(act_start[i]);
    }
    action[act_len] = '\0';

    const char *raw_payload = close + 2;
    char payload[128];
    if (strlen(raw_payload) >= sizeof(payload) ||
        fold_and_collapse_spaces(raw_payload, 0, payload, sizeof(payload), false) != JTTY_OK) {
        return JTTY_ERR_INVALID_TAG;
    }
    if (payload[0] == '\0') {
        return JTTY_ERR_INVALID_TAG;
    }

    token_span_t toks[8];
    size_t ntok = split_tokens(payload, toks, 8);

    jtty_atom_t atoms[2];
    memset(atoms, 0, sizeof(atoms));
    size_t count = 0;
    jtty_err_t err = JTTY_OK;

    if (strcmp(action, "CQ") == 0 ||
        strcmp(action, "MYCALL") == 0 ||
        strcmp(action, "HISCALL") == 0) {
        if (ntok != 1) {
            return JTTY_ERR_INVALID_CALL;
        }
        atoms[0].type = JTTY_ATOM_CALL;
        atoms[0].u.call.action = (strcmp(action, "CQ") == 0) ? JTTY_CALL_CQ : JTTY_CALL_ONLY;
        err = parse_native_call(payload, atoms[0].u.call.call);
        if (err != JTTY_OK) return err;
        count = 1;
    } else if (strcmp(action, "CALL_TU_CQ") == 0 ||
               strcmp(action, "CALL_MY") == 0 ||
               strcmp(action, "CALL_TU_MY") == 0) {
        if (ntok != 2) {
            return JTTY_ERR_INVALID_CALL;
        }
        char c0[32], c1[32];
        if (toks[0].len >= sizeof(c0) || toks[1].len >= sizeof(c1)) {
            return JTTY_ERR_INVALID_CALL;
        }
        memcpy(c0, payload + toks[0].start, toks[0].len); c0[toks[0].len] = '\0';
        memcpy(c1, payload + toks[1].start, toks[1].len); c1[toks[1].len] = '\0';

        atoms[0].type = JTTY_ATOM_CALL;
        atoms[0].u.call.action = (strcmp(action, "CALL_MY") == 0) ? JTTY_CALL_ONLY : JTTY_CALL_TU;
        err = parse_native_call(c0, atoms[0].u.call.call);
        if (err != JTTY_OK) return err;

        atoms[1].type = JTTY_ATOM_CALL;
        atoms[1].u.call.action = (strcmp(action, "CALL_TU_CQ") == 0) ? JTTY_CALL_CQ : JTTY_CALL_ONLY;
        err = parse_native_call(c1, atoms[1].u.call.call);
        if (err != JTTY_OK) return err;
        count = 2;
    } else if (strcmp(action, "CALL_EXCH") == 0 ||
               strcmp(action, "TU_NOW_EXCH") == 0) {
        if (ntok < 2) {
            return JTTY_ERR_INVALID_EXCHANGE;
        }
        char c0[32];
        if (toks[0].len >= sizeof(c0)) {
            return JTTY_ERR_INVALID_CALL;
        }
        memcpy(c0, payload + toks[0].start, toks[0].len); c0[toks[0].len] = '\0';

        atoms[0].type = JTTY_ATOM_CALL;
        atoms[0].u.call.action = (strcmp(action, "CALL_EXCH") == 0)
                                     ? JTTY_CALL_ONLY : JTTY_CALL_TU_NOW;
        err = parse_native_call(c0, atoms[0].u.call.call);
        if (err != JTTY_OK) return err;

        const char *exch_str = payload + toks[1].start;
        err = parse_profile_exchange(exch_str, profile, false, false, 0, false, &atoms[1]);
        if (err != JTTY_OK) return err;
        count = 2;
    } else if (strcmp(action, "EXCH") == 0) {
        err = parse_profile_exchange(payload, profile, false, false, 0, false, &atoms[0]);
        if (err != JTTY_OK) return err;
        count = 1;
    } else if (strcmp(action, "GRID") == 0) {
        if (ntok != 1) {
            return JTTY_ERR_INVALID_GRID;
        }
        atoms[0].type = JTTY_ATOM_GRID4;
        atoms[0].u.grid4.role = 0;
        err = parse_native_grid(payload, atoms[0].u.grid4.grid);
        if (err != JTTY_OK) return err;
        count = 1;
    } else if (strcmp(action, "CONTROL") == 0) {
        int pid = jtty_control_phrase_lookup(payload);
        if (pid < 0) {
            return JTTY_ERR_INVALID_PHRASE;
        }
        atoms[0].type = JTTY_ATOM_CONTROL;
        atoms[0].u.control.phrase_id = (uint8_t)pid;
        count = 1;
    } else {
        return JTTY_ERR_INVALID_TAG;
    }

    return finalize_native_atoms(atoms, count, out_frames, max_frames, out_count,
                                 out_rendered, rendered_size);
}
