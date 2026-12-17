#ifndef JTTY_H
#define JTTY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Protocol limits */
#define JTTY_FRAME_BITS           34
#define JTTY_FRAME_MASK           ((uint64_t)0x3FFFFFFFFULL)
#define JTTY_MAX_TEXT_LEN         80
#define JTTY_MAX_FRAMES           16
#define JTTY_NUM_ARRL_SECTIONS    86
#define JTTY_NUM_CONTROL_PHRASES  18

/* Error codes */
typedef enum {
    JTTY_OK = 0,
    JTTY_ERR_INVALID_ARG = -1,
    JTTY_ERR_INVALID_FRAME = -2,
    JTTY_ERR_INVALID_CALL = -3,
    JTTY_ERR_INVALID_TOKEN = -4,
    JTTY_ERR_INVALID_RANGE = -5,
    JTTY_ERR_INVALID_GRID = -6,
    JTTY_ERR_INVALID_SECTION = -7,
    JTTY_ERR_INVALID_PHRASE = -8,
    JTTY_ERR_INVALID_EXCHANGE = -9,
    JTTY_ERR_INVALID_TAG = -10,
    JTTY_ERR_EMPTY = -11,
    JTTY_ERR_TOO_LONG = -12,
    JTTY_ERR_BUFFER_TOO_SMALL = -13
} jtty_err_t;

/* Exchange profiles for automatic text packing, native macros, and N1MM */
typedef enum {
    JTTY_PROFILE_UNKNOWN = 0,
    JTTY_PROFILE_FIELD_DAY = 1,
    JTTY_PROFILE_RTTY_ROUNDUP = 2
} jtty_profile_t;

/* Top-level i2 values (bits 31-32) */
typedef enum {
    JTTY_I2_CALL0 = 0,
    JTTY_I2_CALL1 = 1,
    JTTY_I2_STRUCT30 = 2,
    JTTY_I2_TEXT5 = 3
} jtty_i2_t;

/* Assigned Call28 actions (i2.n2) */
typedef enum {
    JTTY_CALL_CQ = 0,          /* 0.0: CQ <call> CQ */
    JTTY_CALL_ONLY = 1,        /* 0.1: <call> */
    JTTY_CALL_TU_CQ = 2,       /* 0.2: TU <call> CQ */
    JTTY_CALL_TU = 3,          /* 0.3: <call> TU */
    JTTY_CALL_AGN = 4,         /* 1.0: <call> AGN? */
    JTTY_CALL_TU_NOW = 5       /* 1.1: TU NOW <call> */
} jtty_call_action_t;

/* STRUCT30 family3 values (bits 28-30) */
typedef enum {
    JTTY_FAM_EXCH_NUM = 0,
    JTTY_FAM_EXCH_LOC = 1,
    JTTY_FAM_EXCH_PAIR = 2,
    JTTY_FAM_EXCH_NUM_TIME = 3,
    JTTY_FAM_MISC = 4,
    JTTY_FAM_PROFILED = 5,     /* reserved / invalid in v1 */
    JTTY_FAM_VERSIONED = 6,    /* reserved / invalid in v1 */
    JTTY_FAM_INVALID = 7       /* invalid guard */
} jtty_struct_family_t;

/* EXCH_NUM kind4 values */
typedef enum {
    JTTY_NUM_SERIAL = 0,
    JTTY_NUM_CQ_ZONE = 1,
    JTTY_NUM_ITU_ZONE = 2,
    JTTY_NUM_AGE = 3,
    JTTY_NUM_POWER = 4,
    JTTY_NUM_CHECK = 5,
    JTTY_NUM_FIRST_LICENSE_YEAR = 6,
    JTTY_NUM_GENERIC_NUMERIC = 7
} jtty_num_kind_t;

/* EXCH_LOC kind4 values */
typedef enum {
    JTTY_LOC_STATE_PROVINCE = 0,
    JTTY_LOC_ARRL_RAC_SECTION = 1,
    JTTY_LOC_COUNTRY_PREFIX = 2,
    JTTY_LOC_GENERIC_QTH = 3,
    JTTY_LOC_LOCAL_ADMIN_CODE = 4
} jtty_loc_kind_t;

/* EXCH_PAIR schema3 values */
typedef enum {
    JTTY_PAIR_ZONE_LOC3 = 0,
    JTTY_PAIR_CLASS_SECTION = 1
} jtty_pair_schema_t;

/* MISC subtype4 values */
typedef enum {
    JTTY_MISC_CONTROL = 0,
    JTTY_MISC_GRID4 = 1
} jtty_misc_subtype_t;

/* High-level decoded/encoded atom classification */
typedef enum {
    JTTY_ATOM_CALL = 0,
    JTTY_ATOM_EXCH_NUM = 1,
    JTTY_ATOM_EXCH_LOC = 2,
    JTTY_ATOM_ZONE_LOC3 = 3,
    JTTY_ATOM_CLASS_SECTION = 4,
    JTTY_ATOM_EXCH_NUM_TIME = 5,
    JTTY_ATOM_CONTROL = 6,
    JTTY_ATOM_GRID4 = 7,
    JTTY_ATOM_TEXT5 = 8
} jtty_atom_type_t;

/* Decoded or to-be-encoded JTTY source atom */
typedef struct {
    jtty_atom_type_t type;
    bool eom; /* Bit 34: End-of-message flag */
    union {
        struct {
            jtty_call_action_t action;
            char call[8]; /* Up to 7 chars (e.g. 3DA0ABC) + NUL */
        } call;
        struct {
            uint8_t role; /* 0 = field-only, 1 = full ("599 ") */
            jtty_num_kind_t kind;
            uint32_t value; /* 0..131071 (domain checked per kind) */
        } exch_num;
        struct {
            uint8_t role; /* 0 = field-only, 1 = full ("599 ") */
            jtty_loc_kind_t kind;
            char token[4]; /* 2 or 3 base-36 chars + NUL */
        } exch_loc;
        struct {
            uint8_t cq_zone; /* 1..40 */
            char token[4];   /* 2 or 3 base-36 chars + NUL */
        } zone_loc3;
        struct {
            uint8_t count;      /* 1..32 */
            char class_letter;  /* 'A'..'F' */
            uint8_t section_id; /* 1..86 (1-based index into PACK77_ARRL_SECTIONS) */
        } class_section;
        struct {
            uint8_t role;         /* 0 = field-only, 1 = full ("599 ") */
            uint16_t serial;      /* 0..16383 */
            uint16_t minute_of_day; /* 0..1439 */
        } exch_num_time;
        struct {
            uint8_t phrase_id; /* 0..17 */
        } control;
        struct {
            uint8_t role; /* 0 = field-only, 1 = full ("599 ") */
            char grid[5]; /* 4 chars AA00..RR99 + NUL */
        } grid4;
        struct {
            char chars[6]; /* Exactly 5 TEXT5 characters + NUL */
        } text5;
    } u;
} jtty_atom_t;

/* Streaming receiver state */
typedef struct {
    char buf[JTTY_MAX_TEXT_LEN + 1];
    size_t len;
    bool active;
    bool complete;
} jtty_rx_t;

/* Runtime context for native function-key macro compilation */
typedef struct {
    jtty_profile_t profile;
    const char *my_call;
    const char *his_call;
    const char *queue_call;
    const char *my_grid;
    const char *exchange;   /* Configured %E value (e.g. "001", "1D EMA", "CA", "DX", "#") */
    uint32_t serial_num;    /* Current TX serial number (used for %N or "#" sentinel) */
    bool has_serial_num;    /* True if serial_num is valid */
    bool rtty_dx_is_serial; /* True if local RTTY config uses "DX" sentinel for serial */
} jtty_macro_ctx_t;

/* ---- Core Lookup & Primitive Codecs ---- */

const char *jtty_err_str(jtty_err_t err);
jtty_err_t jtty_parse_profile(const char *str, jtty_profile_t *out_profile);

/* Standard WSJT-X call28 codec (standard calls with exact round-trip only) */
jtty_err_t jtty_pack28(const char *call, uint32_t *out_call28);
jtty_err_t jtty_unpack28(uint32_t call28, char out_call[8]);

/* Base-36 2/3-character token codec */
jtty_err_t jtty_base36_encode(const char *token, uint8_t *out_len1, uint16_t *out_tok16);
jtty_err_t jtty_base36_decode(uint8_t len1, uint16_t tok16, char out_token[4]);

/* Maidenhead GRID4 codec (AA00..RR99 -> 0..32399) */
jtty_err_t jtty_grid4_encode(const char *grid, uint16_t *out_code15);
jtty_err_t jtty_grid4_decode(uint16_t code15, char out_grid[5]);

/* ARRL/RAC section registry (1..86) */
uint8_t jtty_arrl_section_lookup(const char *sec); /* Returns 1..86, or 0 if invalid */
const char *jtty_arrl_section_name(uint8_t section_id); /* Returns NULL if out of range */

/* CONTROL phrase registry (0..17) */
int jtty_control_phrase_lookup(const char *phrase); /* Returns 0..17, or -1 if not found */
const char *jtty_control_phrase_name(uint8_t phrase_id); /* Returns NULL if out of range */

/* TEXT5 64-character alphabet */
int jtty_text5_char_to_val(char c); /* Returns 0..63, or -1 if unsupported */
char jtty_text5_val_to_char(uint8_t val); /* val 0..63 */

/* ---- Single-Frame Wire Codec ---- */

/* Encodes an atom into a 34-bit JTTY frame (bits 33..0 in uint64_t).
 * Validates all fields and sets bit 33 (spec reserved) = 0 and bit 34 = atom->eom. */
jtty_err_t jtty_encode_frame(const jtty_atom_t *atom, uint64_t *out_frame);

/* Decodes and strictly validates a 34-bit JTTY frame.
 * Rejects all-zero grammar, nonzero reserved bits, unassigned types/families/subtypes/enums,
 * out-of-range fields, and non-round-tripping callsigns. */
jtty_err_t jtty_decode_frame(uint64_t frame, jtty_atom_t *out_atom);

/* Renders a single atom's canonical display string (without implicit trailing space).
 * For TEXT5, writes all 5 characters verbatim. */
jtty_err_t jtty_render_atom(const jtty_atom_t *atom, char *out_buf, size_t out_size);

/* Formats a 34-bit frame as a 34-character '0'/'1' string (bits 1-34, MSB first). */
void jtty_format_frame_bits(uint64_t frame, char out_bits[35]);

/* ---- Atom Sequence & Streaming Receiver ---- */

/* Encodes an array of atoms into 34-bit frames, forcing EOM=0 on all except the last atom. */
jtty_err_t jtty_encode_atoms(const jtty_atom_t *atoms, size_t count,
                             uint64_t *out_frames, size_t max_frames);

/* Decodes a sequence of 34-bit frames into a canonical display message (<= 80 chars).
 * Rejects if any frame is invalid. */
jtty_err_t jtty_decode_frames(const uint64_t *frames, size_t count,
                              char *out_msg, size_t out_size);

/* Initializes/resets a streaming receiver accumulator. */
void jtty_rx_init(jtty_rx_t *rx);

/* Feeds one received 34-bit frame into the accumulator.
 * If invalid, leaves rx unchanged and returns an error.
 * If valid and EOM=1, sets rx->complete=true and copies the finalized message into out_msg (if non-NULL). */
jtty_err_t jtty_rx_feed(jtty_rx_t *rx, uint64_t frame,
                        char *out_msg, size_t out_size, bool *out_complete);

/* ---- Automatic Text Packing (Literal Source Interface) ---- */

/* Normalizes literal text: truncates to 80 chars, uppercases, maps unsupported chars to '#',
 * trims leading/trailing ASCII spaces, collapses repeated ASCII spaces. */
jtty_err_t jtty_normalize_text(const char *input, char *out_norm, size_t out_size);

/* Packs arbitrary text using the optimal DP packer under the given exchange profile.
 * If out_canonical is non-NULL, writes the normalized (and RTTY-canonicalized) text.
 * Produces 1..16 frames with EOM=1 only on the final frame. */
jtty_err_t jtty_pack_text(const char *input, jtty_profile_t profile,
                          uint64_t *out_frames, size_t max_frames, size_t *out_count,
                          char *out_canonical, size_t canonical_size);

/* ---- Native Function Keys (NativeMacro Contract) ---- */

/* Migrates exact former default templates ("%H 599 %N", "TU NOW %Q 599 %N", "599 %N")
 * to their %E equivalents. Returns true if migrated. */
bool jtty_migrate_legacy_template(const char *tmpl, char *out_migrated, size_t out_size);

/* Compiles a function-key template under NativeMacro rules.
 * Recognized templates encode strictly as native atoms (rejecting invalid runtime values).
 * Unrecognized templates expand placeholders and pack via jtty_pack_text. */
jtty_err_t jtty_compile_native_macro(const char *tmpl, const jtty_macro_ctx_t *ctx,
                                     uint64_t *out_frames, size_t max_frames, size_t *out_count,
                                     char *out_rendered, size_t rendered_size);

/* ---- Tagged N1MM TXTEXT Interface ---- */

/* Compiles an N1MM TXTEXT string (either tagged "[[JTTY:<ACTION>]]<payload>" or untagged).
 * Malformed/unknown leading JTTY tags or invalid payloads are strictly rejected. */
jtty_err_t jtty_compile_n1mm(const char *txtext, jtty_profile_t profile,
                             uint64_t *out_frames, size_t max_frames, size_t *out_count,
                             char *out_rendered, size_t rendered_size);

#ifdef __cplusplus
}
#endif

#endif /* JTTY_H */
