#include "jtty.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, ...)                                                         \
    do {                                                                         \
        if (cond) {                                                              \
            ++g_pass;                                                            \
        } else {                                                                 \
            ++g_fail;                                                            \
            fprintf(stderr, "FAIL [%s:%d]: ", __FILE__, __LINE__);               \
            fprintf(stderr, __VA_ARGS__);                                        \
            fprintf(stderr, "\n");                                               \
        }                                                                        \
    } while (0)

static void verify_vector(const char *name, const jtty_atom_t *atom,
                          const char *expected_bits, uint64_t expected_hex,
                          const char *expected_render) {
    uint64_t frame = 0;
    jtty_err_t err = jtty_encode_frame(atom, &frame);
    CHECK(err == JTTY_OK, "%s: encode failed (%s)", name, jtty_err_str(err));

    char bits[35];
    jtty_format_frame_bits(frame, bits);
    CHECK(strcmp(bits, expected_bits) == 0,
          "%s: bits got=%s want=%s", name, bits, expected_bits);
    CHECK(frame == expected_hex,
          "%s: hex got=0x%09" PRIX64 " want=0x%09" PRIX64, name, frame, expected_hex);

    jtty_atom_t dec;
    err = jtty_decode_frame(frame, &dec);
    CHECK(err == JTTY_OK, "%s: decode failed (%s)", name, jtty_err_str(err));
    CHECK(dec.type == atom->type && dec.eom == atom->eom,
          "%s: decoded type/eom mismatch", name);

    char rendered[32];
    err = jtty_render_atom(&dec, rendered, sizeof(rendered));
    CHECK(err == JTTY_OK, "%s: render failed (%s)", name, jtty_err_str(err));
    CHECK(strcmp(rendered, expected_render) == 0,
          "%s: render got=\"%s\" want=\"%s\"", name, rendered, expected_render);
}

/* 1. All 10 representative 34-bit vectors from the specification */
static void test_spec_vectors(void) {
    jtty_atom_t a;

    /* CQ K1ABC CQ */
    memset(&a, 0, sizeof(a));
    a.type = JTTY_ATOM_CALL;
    a.eom = true;
    a.u.call.action = JTTY_CALL_CQ;
    strcpy(a.u.call.call, "K1ABC");
    verify_vector("CQ K1ABC CQ", &a,
                  "0000100110111101111000110101000001", 0x026F78D41ULL, "CQ K1ABC CQ");

    /* EXCH_NUM full SERIAL 123, more */
    memset(&a, 0, sizeof(a));
    a.type = JTTY_ATOM_EXCH_NUM;
    a.eom = false;
    a.u.exch_num.role = 1;
    a.u.exch_num.kind = JTTY_NUM_SERIAL;
    a.u.exch_num.value = 123;
    verify_vector("EXCH_NUM full SERIAL 123, more", &a,
                  "1000000000000001111011000000001000", 0x20007B008ULL, "599 123");

    /* EXCH_NUM full SERIAL 123, EOM */
    a.eom = true;
    verify_vector("EXCH_NUM full SERIAL 123, EOM", &a,
                  "1000000000000001111011000000001001", 0x20007B009ULL, "599 123");

    /* EXCH_LOC full STATE CA
     * Note: 0x2001BA019 in binary is 1000000000000110111010000000011001 ("CA" = 442 = 0x1BA).
     * (The spec table's binary column has a typo ...111101... = 0x1BD = "CD", while its hex 0x2001BA019 is exact.) */
    memset(&a, 0, sizeof(a));
    a.type = JTTY_ATOM_EXCH_LOC;
    a.eom = true;
    a.u.exch_loc.role = 1;
    a.u.exch_loc.kind = JTTY_LOC_STATE_PROVINCE;
    strcpy(a.u.exch_loc.token, "CA");
    verify_vector("EXCH_LOC full STATE CA", &a,
                  "1000000000000110111010000000011001", 0x2001BA019ULL, "599 CA");

    /* ZONE_LOC3 05 NWT */
    memset(&a, 0, sizeof(a));
    a.type = JTTY_ATOM_ZONE_LOC3;
    a.eom = true;
    a.u.zone_loc3.cq_zone = 5;
    strcpy(a.u.zone_loc3.token, "NWT");
    verify_vector("ZONE_LOC3 05 NWT", &a,
                  "0000001011011110010000110100101001", 0x00B790D29ULL, "599 05 NWT");

    /* CLASS_SECTION 1D EMA */
    memset(&a, 0, sizeof(a));
    a.type = JTTY_ATOM_CLASS_SECTION;
    a.eom = true;
    a.u.class_section.count = 1;
    a.u.class_section.class_letter = 'D';
    a.u.class_section.section_id = jtty_arrl_section_lookup("EMA");
    CHECK(a.u.class_section.section_id == 11, "EMA section_id=%u", a.u.class_section.section_id);
    verify_vector("CLASS_SECTION 1D EMA", &a,
                  "0010000010110001011000000000101001", 0x082C58029ULL, "1D EMA");

    /* EXCH_NUM_TIME full 156 1749 */
    memset(&a, 0, sizeof(a));
    a.type = JTTY_ATOM_EXCH_NUM_TIME;
    a.eom = true;
    a.u.exch_num_time.role = 1;
    a.u.exch_num_time.serial = 156;
    a.u.exch_num_time.minute_of_day = 17 * 60 + 49;
    verify_vector("EXCH_NUM_TIME full 156 1749", &a,
                  "1000000100111001000010110100111001", 0x204E42D39ULL, "599 156 1749");

    /* CONTROL AGN? */
    memset(&a, 0, sizeof(a));
    a.type = JTTY_ATOM_CONTROL;
    a.eom = true;
    a.u.control.phrase_id = 0;
    verify_vector("CONTROL AGN?", &a,
                  "0000000000000000000000000001001001", 0x000000049ULL, "AGN?");

    /* GRID4 field-only FN42 */
    memset(&a, 0, sizeof(a));
    a.type = JTTY_ATOM_GRID4;
    a.eom = true;
    a.u.grid4.role = 0;
    strcpy(a.u.grid4.grid, "FN42");
    verify_vector("GRID4 field-only FN42", &a,
                  "0001001010000110011000000001001001", 0x04A198049ULL, "FN42");

    /* TEXT5 HELLO */
    memset(&a, 0, sizeof(a));
    a.type = JTTY_ATOM_TEXT5;
    a.eom = true;
    strcpy(a.u.text5.chars, "HELLO");
    verify_vector("TEXT5 HELLO", &a,
                  "0100010011100101010101010110001101", 0x11395558DULL, "HELLO");
}

/* 2. Call28 grammar, all 6 actions, special prefixes, invalid calls */
static void test_call28_and_actions(void) {
    const char *valid_calls[] = {
        "K1ABC", "W1AW", "G3XYZ", "DL2ABC", "4U1ITU", "9A1A", "2E0ABC",
        "E73A", "K1A", "3D0AQ", "QA1A", "Q1A"
    };
    for (size_t i = 0; i < sizeof(valid_calls) / sizeof(valid_calls[0]); ++i) {
        uint32_t c28 = 0;
        char out[8];
        CHECK(jtty_pack28(valid_calls[i], &c28) == JTTY_OK, "pack28(%s)", valid_calls[i]);
        CHECK(jtty_unpack28(c28, out) == JTTY_OK, "unpack28(%s)", valid_calls[i]);
        CHECK(strcmp(out, valid_calls[i]) == 0, "roundtrip %s -> %s", valid_calls[i], out);
    }

    const char *invalid_calls[] = {
        "", "CQ", "DE", "QRZ", "W1", "1A", "12A", "123A", "599", "FN42",
        "K1AB1", "K1ABCD", "DL/K1A", "K1ABC/P", "3DA0AQ", "3XY1ABC", "k1abc", "K1 A"
    };
    for (size_t i = 0; i < sizeof(invalid_calls) / sizeof(invalid_calls[0]); ++i) {
        uint32_t c28 = 0;
        CHECK(jtty_pack28(invalid_calls[i], &c28) != JTTY_OK,
              "pack28 should reject %s", invalid_calls[i]);
    }

    /* All 6 call actions render exactly */
    const struct {
        jtty_call_action_t act;
        const char *want;
    } cases[] = {
        {JTTY_CALL_CQ,     "CQ K1ABC CQ"},
        {JTTY_CALL_ONLY,   "K1ABC"},
        {JTTY_CALL_TU_CQ,  "TU K1ABC CQ"},
        {JTTY_CALL_TU,     "K1ABC TU"},
        {JTTY_CALL_AGN,    "K1ABC AGN?"},
        {JTTY_CALL_TU_NOW, "TU NOW K1ABC"}
    };
    for (size_t i = 0; i < 6; ++i) {
        jtty_atom_t a, dec;
        memset(&a, 0, sizeof(a));
        a.type = JTTY_ATOM_CALL;
        a.eom = true;
        a.u.call.action = cases[i].act;
        strcpy(a.u.call.call, "K1ABC");
        uint64_t f = 0;
        char buf[32];
        CHECK(jtty_encode_frame(&a, &f) == JTTY_OK, "call action %zu encode", i);
        CHECK(jtty_decode_frame(f, &dec) == JTTY_OK, "call action %zu decode", i);
        CHECK(jtty_render_atom(&dec, buf, sizeof(buf)) == JTTY_OK, "call action %zu render", i);
        CHECK(strcmp(buf, cases[i].want) == 0, "got \"%s\" want \"%s\"", buf, cases[i].want);
    }
}

/* 3. All STRUCT30 families, domains, and strict wire validation */
static void test_struct30_and_validation(void) {
    jtty_atom_t a, dec;
    uint64_t f = 0;
    char buf[32];

    /* EXCH_NUM formatting across all 8 kinds */
    const struct {
        uint8_t role;
        jtty_num_kind_t kind;
        uint32_t val;
        const char *want;
    } num_cases[] = {
        {0, JTTY_NUM_SERIAL,             0,      "000"},
        {1, JTTY_NUM_SERIAL,             5,      "599 005"},
        {1, JTTY_NUM_SERIAL,             131071, "599 131071"},
        {0, JTTY_NUM_CQ_ZONE,            5,      "05"},
        {1, JTTY_NUM_CQ_ZONE,            40,     "599 40"},
        {0, JTTY_NUM_ITU_ZONE,           8,      "08"},
        {1, JTTY_NUM_ITU_ZONE,           90,     "599 90"},
        {0, JTTY_NUM_AGE,                7,      "7"},
        {1, JTTY_NUM_POWER,              100,    "599 100"},
        {0, JTTY_NUM_CHECK,              5,      "05"},
        {0, JTTY_NUM_FIRST_LICENSE_YEAR, 1984,   "1984"},
        {0, JTTY_NUM_FIRST_LICENSE_YEAR, 42,     "0042"},
        {0, JTTY_NUM_GENERIC_NUMERIC,    0,      "0"},
        {1, JTTY_NUM_GENERIC_NUMERIC,    12345,  "599 12345"}
    };
    for (size_t i = 0; i < sizeof(num_cases) / sizeof(num_cases[0]); ++i) {
        memset(&a, 0, sizeof(a));
        a.type = JTTY_ATOM_EXCH_NUM;
        a.eom = true;
        a.u.exch_num.role = num_cases[i].role;
        a.u.exch_num.kind = num_cases[i].kind;
        a.u.exch_num.value = num_cases[i].val;
        CHECK(jtty_encode_frame(&a, &f) == JTTY_OK, "num case %zu encode", i);
        CHECK(jtty_decode_frame(f, &dec) == JTTY_OK, "num case %zu decode", i);
        CHECK(jtty_render_atom(&dec, buf, sizeof(buf)) == JTTY_OK, "num case %zu render", i);
        CHECK(strcmp(buf, num_cases[i].want) == 0, "num case %zu got=%s want=%s", i, buf, num_cases[i].want);
    }

    /* Out-of-range EXCH_NUM rejected */
    memset(&a, 0, sizeof(a));
    a.type = JTTY_ATOM_EXCH_NUM;
    a.u.exch_num.kind = JTTY_NUM_CQ_ZONE; a.u.exch_num.value = 0;
    CHECK(jtty_encode_frame(&a, &f) != JTTY_OK, "CQ_ZONE 0 rejected");
    a.u.exch_num.value = 41;
    CHECK(jtty_encode_frame(&a, &f) != JTTY_OK, "CQ_ZONE 41 rejected");
    a.u.exch_num.kind = JTTY_NUM_ITU_ZONE; a.u.exch_num.value = 91;
    CHECK(jtty_encode_frame(&a, &f) != JTTY_OK, "ITU_ZONE 91 rejected");
    a.u.exch_num.kind = JTTY_NUM_FIRST_LICENSE_YEAR; a.u.exch_num.value = 10000;
    CHECK(jtty_encode_frame(&a, &f) != JTTY_OK, "FIRST_LICENSE_YEAR 10000 rejected");

    /* Base-36 rules */
    uint8_t l1; uint16_t t16; char tok[4];
    CHECK(jtty_base36_encode("00", &l1, &t16) == JTTY_OK && l1 == 0 && t16 == 0, "base36 00");
    CHECK(jtty_base36_encode("ZZ", &l1, &t16) == JTTY_OK && l1 == 0 && t16 == 1295, "base36 ZZ");
    CHECK(jtty_base36_encode("100", &l1, &t16) == JTTY_OK && l1 == 1 && t16 == 1296, "base36 100");
    CHECK(jtty_base36_encode("ZZZ", &l1, &t16) == JTTY_OK && l1 == 1 && t16 == 46655, "base36 ZZZ");
    CHECK(jtty_base36_encode("0CA", &l1, &t16) != JTTY_OK, "base36 3-char leading zero rejected");
    CHECK(jtty_base36_encode("000", &l1, &t16) != JTTY_OK, "base36 000 rejected");
    CHECK(jtty_base36_decode(0, 1296, tok) != JTTY_OK, "base36 decode len=0 >= 36^2 rejected");
    CHECK(jtty_base36_decode(1, 1295, tok) != JTTY_OK, "base36 decode len=1 < 36^2 rejected");
    CHECK(jtty_base36_decode(1, 46656, tok) != JTTY_OK, "base36 decode len=1 >= 36^3 rejected");

    /* GRID4 domain */
    uint16_t gcode; char gstr[5];
    CHECK(jtty_grid4_encode("AA00", &gcode) == JTTY_OK && gcode == 0, "AA00 = 0");
    CHECK(jtty_grid4_encode("RR99", &gcode) == JTTY_OK && gcode == 32399, "RR99 = 32399");
    CHECK(jtty_grid4_encode("RS00", &gcode) != JTTY_OK, "RS00 rejected");
    CHECK(jtty_grid4_decode(32400, gstr) != JTTY_OK, "grid4 32400 rejected");

    /* All 18 CONTROL phrases */
    for (uint8_t id = 0; id < JTTY_NUM_CONTROL_PHRASES; ++id) {
        memset(&a, 0, sizeof(a));
        a.type = JTTY_ATOM_CONTROL;
        a.u.control.phrase_id = id;
        CHECK(jtty_encode_frame(&a, &f) == JTTY_OK, "control %u encode", id);
        CHECK(jtty_decode_frame(f, &dec) == JTTY_OK, "control %u decode", id);
        CHECK(jtty_render_atom(&dec, buf, sizeof(buf)) == JTTY_OK, "control %u render", id);
        CHECK(jtty_control_phrase_lookup(buf) == (int)id, "control %u lookup", id);
    }

    /* All 86 ARRL sections (verified against WSJT-X packjt77.f90 csec) */
    for (uint8_t sec = 1; sec <= JTTY_NUM_ARRL_SECTIONS; ++sec) {
        const char *name = jtty_arrl_section_name(sec);
        CHECK(name != NULL, "section %u non-null", sec);
        CHECK(jtty_arrl_section_lookup(name) == sec, "section %u (%s) roundtrip", sec, name);
    }
    CHECK(jtty_arrl_section_lookup("EMA") == 11, "EMA == 11");
    CHECK(jtty_arrl_section_lookup("GH")  == 16, "GH == 16");
    CHECK(jtty_arrl_section_lookup("NS")  == 25, "NS == 25");
    CHECK(jtty_arrl_section_lookup("TER") == 44, "TER == 44");
    CHECK(jtty_arrl_section_lookup("DX")  == 84, "DX == 84");
    CHECK(jtty_arrl_section_lookup("PE")  == 85, "PE == 85");
    CHECK(jtty_arrl_section_lookup("NB")  == 86, "NB == 86");
    CHECK(jtty_arrl_section_name(0) == NULL, "section 0 invalid");
    CHECK(jtty_arrl_section_name(87) == NULL, "section 87 invalid");

    /* Strict wire-level rejection of invalid frames */
    CHECK(jtty_decode_frame(0x000000000ULL, &dec) != JTTY_OK, "all-zero sentinel EOM=0");
    CHECK(jtty_decode_frame(0x000000001ULL, &dec) != JTTY_OK, "all-zero sentinel EOM=1");
    CHECK(jtty_decode_frame(0x026F78D41ULL | 0x2ULL, &dec) != JTTY_OK, "bit 33 reserved=1");
    CHECK(jtty_decode_frame((1ULL << 34) | 0x026F78D41ULL, &dec) != JTTY_OK, ">34 bits set");
    /* i2.n2 = 1.2 and 1.3 reserved */
    uint32_t k1abc = 0;
    jtty_pack28("K1ABC", &k1abc);
    CHECK(jtty_decode_frame((((uint64_t)k1abc << 4) | (2U << 2) | 1U) << 2, &dec) != JTTY_OK, "1.2 reserved");
    CHECK(jtty_decode_frame((((uint64_t)k1abc << 4) | (3U << 2) | 1U) << 2, &dec) != JTTY_OK, "1.3 reserved");
    /* STRUCT30 reserved families 5, 6, 7 */
    for (uint32_t fam = 5; fam <= 7; ++fam) {
        uint64_t bad = (((uint64_t)fam << 2) | JTTY_I2_STRUCT30) << 2;
        CHECK(jtty_decode_frame(bad, &dec) != JTTY_OK, "family %u reserved", fam);
    }
    /* Nonzero reserved bits inside valid families */
    CHECK(jtty_decode_frame(0x20007B009ULL | (1ULL << 7), &dec) != JTTY_OK, "EXCH_NUM zero5 != 0");
    CHECK(jtty_decode_frame(0x2001BA019ULL | (1ULL << 7), &dec) != JTTY_OK, "EXCH_LOC zero5 != 0");
    CHECK(jtty_decode_frame(0x00B790D29ULL | (1ULL << 7), &dec) != JTTY_OK, "ZONE_LOC3 zero1 != 0");
    CHECK(jtty_decode_frame(0x082C58029ULL | (1ULL << 8), &dec) != JTTY_OK, "CLASS_SECTION zero7 != 0");
    CHECK(jtty_decode_frame(0x204E42D39ULL | (1ULL << 7), &dec) != JTTY_OK, "EXCH_NUM_TIME zero1 != 0");
    CHECK(jtty_decode_frame(0x000000049ULL | (1ULL << 7), &dec) != JTTY_OK, "CONTROL zero16 != 0");
    CHECK(jtty_decode_frame(0x04A198049ULL | (1ULL << 7), &dec) != JTTY_OK, "GRID4 zero7 != 0");
    /* EXCH_NUM_TIME minute 1440 invalid */
    {
        uint32_t body27 = (1U << 26) | (156U << 12) | (1440U << 1);
        uint32_t g32 = (body27 << 5) | (JTTY_FAM_EXCH_NUM_TIME << 2) | JTTY_I2_STRUCT30;
        CHECK(jtty_decode_frame(((uint64_t)g32 << 2) | 1ULL, &dec) != JTTY_OK, "minute 1440 rejected");
    }
    /* CONTROL phrase 18 invalid */
    {
        uint32_t body27 = (JTTY_MISC_CONTROL << 23) | (18U << 16);
        uint32_t g32 = (body27 << 5) | (JTTY_FAM_MISC << 2) | JTTY_I2_STRUCT30;
        CHECK(jtty_decode_frame(((uint64_t)g32 << 2) | 1ULL, &dec) != JTTY_OK, "CONTROL 18 rejected");
    }
    /* EXCH_NUM kind 8 invalid */
    {
        uint32_t body27 = (8U << 22);
        uint32_t g32 = (body27 << 5) | (JTTY_FAM_EXCH_NUM << 2) | JTTY_I2_STRUCT30;
        CHECK(jtty_decode_frame(((uint64_t)g32 << 2) | 1ULL, &dec) != JTTY_OK, "EXCH_NUM kind 8 rejected");
    }
    /* EXCH_LOC kind 5 invalid */
    {
        uint32_t body27 = (5U << 22) | (442U << 5);
        uint32_t g32 = (body27 << 5) | (JTTY_FAM_EXCH_LOC << 2) | JTTY_I2_STRUCT30;
        CHECK(jtty_decode_frame(((uint64_t)g32 << 2) | 1ULL, &dec) != JTTY_OK, "EXCH_LOC kind 5 rejected");
    }
    /* EXCH_PAIR schema 2 invalid */
    {
        uint32_t body27 = (2U << 24);
        uint32_t g32 = (body27 << 5) | (JTTY_FAM_EXCH_PAIR << 2) | JTTY_I2_STRUCT30;
        CHECK(jtty_decode_frame(((uint64_t)g32 << 2) | 1ULL, &dec) != JTTY_OK, "EXCH_PAIR schema 2 rejected");
    }
    /* MISC subtype 2 invalid */
    {
        uint32_t body27 = (2U << 23);
        uint32_t g32 = (body27 << 5) | (JTTY_FAM_MISC << 2) | JTTY_I2_STRUCT30;
        CHECK(jtty_decode_frame(((uint64_t)g32 << 2) | 1ULL, &dec) != JTTY_OK, "MISC subtype 2 rejected");
    }
}

/* 4. Streaming receiver accumulator & 80-char truncation */
static void test_rx_accumulator(void) {
    jtty_rx_t rx;
    jtty_rx_init(&rx);
    char msg[JTTY_MAX_TEXT_LEN + 1];
    bool complete = false;

    /* Invalid frame with EOM=1 must not activate rx or trigger completion */
    CHECK(jtty_rx_feed(&rx, 0x000000001ULL, msg, sizeof(msg), &complete) != JTTY_OK,
          "invalid sentinel rejected");
    CHECK(!rx.active && !rx.complete && !complete, "rx unaffected by invalid frame");

    /* Valid 2-frame sequence: EXCH_NUM more + CONTROL EOM */
    CHECK(jtty_rx_feed(&rx, 0x20007B008ULL, msg, sizeof(msg), &complete) == JTTY_OK, "feed 1");
    CHECK(rx.active && !complete, "not complete after more");
    /* Invalid frame mid-message ignored */
    CHECK(jtty_rx_feed(&rx, 0x20007B009ULL | 0x2ULL, msg, sizeof(msg), &complete) != JTTY_OK,
          "invalid mid-message ignored");
    CHECK(!complete, "still not complete");
    CHECK(jtty_rx_feed(&rx, 0x000000049ULL, msg, sizeof(msg), &complete) == JTTY_OK, "feed 2");
    CHECK(complete && strcmp(msg, "599 123 AGN?") == 0, "assembled got=\"%s\"", msg);

    /* 80-char truncation test (17 TEXT5 frames = 85 chars) */
    uint64_t frames[17];
    jtty_atom_t atoms[17];
    for (int i = 0; i < 17; ++i) {
        memset(&atoms[i], 0, sizeof(atoms[i]));
        atoms[i].type = JTTY_ATOM_TEXT5;
        strcpy(atoms[i].u.text5.chars, "ABCDE");
    }
    CHECK(jtty_encode_atoms(atoms, 17, frames, 17) == JTTY_OK, "encode 17 TEXT5");
    CHECK(jtty_decode_frames(frames, 17, msg, sizeof(msg)) == JTTY_OK, "decode 17 TEXT5");
    CHECK(strlen(msg) == 80, "truncated to 80 chars, got %zu", strlen(msg));
}

/* 5. Automatic text packing & all spec examples */
static void check_pack(const char *input, jtty_profile_t profile,
                       size_t want_frames, const char *want_canonical,
                       jtty_atom_type_t want_first_type) {
    uint64_t frames[JTTY_MAX_FRAMES];
    size_t count = 0;
    char canon[JTTY_MAX_TEXT_LEN + 1];
    char decoded[JTTY_MAX_TEXT_LEN + 1];

    jtty_err_t err = jtty_pack_text(input, profile, frames, JTTY_MAX_FRAMES, &count,
                                    canon, sizeof(canon));
    CHECK(err == JTTY_OK, "pack(\"%s\", p=%d) failed: %s", input, (int)profile, jtty_err_str(err));
    CHECK(count == want_frames, "pack(\"%s\", p=%d): frames got=%zu want=%zu",
          input, (int)profile, count, want_frames);
    CHECK(strcmp(canon, want_canonical) == 0, "pack(\"%s\", p=%d): canon got=\"%s\" want=\"%s\"",
          input, (int)profile, canon, want_canonical);

    err = jtty_decode_frames(frames, count, decoded, sizeof(decoded));
    CHECK(err == JTTY_OK, "decode packed(\"%s\") failed", input);
    CHECK(strcmp(decoded, want_canonical) == 0,
          "roundtrip(\"%s\", p=%d): got=\"%s\" want=\"%s\"",
          input, (int)profile, decoded, want_canonical);

    /* Verify EOM bit on every frame */
    for (size_t i = 0; i < count; ++i) {
        bool eom = (frames[i] & 1ULL) != 0ULL;
        CHECK(eom == (i + 1 == count), "EOM mismatch at frame %zu/%zu", i, count);
    }

    jtty_atom_t first;
    CHECK(jtty_decode_frame(frames[0], &first) == JTTY_OK, "decode first atom");
    CHECK(first.type == want_first_type, "pack(\"%s\", p=%d): first type got=%d want=%d",
          input, (int)profile, (int)first.type, (int)want_first_type);
}

static void test_auto_packing(void) {
    /* Spec single-frame examples under Unknown */
    check_pack("CQ K1ABC CQ", JTTY_PROFILE_UNKNOWN, 1, "CQ K1ABC CQ", JTTY_ATOM_CALL);
    check_pack("599 123",     JTTY_PROFILE_UNKNOWN, 1, "599 123",     JTTY_ATOM_EXCH_NUM);
    check_pack("599 MA",      JTTY_PROFILE_UNKNOWN, 1, "599 MA",      JTTY_ATOM_EXCH_LOC);
    check_pack("599 FN42",    JTTY_PROFILE_UNKNOWN, 1, "599 FN42",    JTTY_ATOM_GRID4);
    check_pack("1D EMA",      JTTY_PROFILE_UNKNOWN, 1, "1D EMA",      JTTY_ATOM_CLASS_SECTION);

    /* Spec leading-zero & RTTY Roundup examples */
    check_pack("599 001",       JTTY_PROFILE_UNKNOWN,      2, "599 001",       JTTY_ATOM_EXCH_NUM);
    check_pack("599 05",        JTTY_PROFILE_UNKNOWN,      2, "599 05",        JTTY_ATOM_EXCH_NUM);
    check_pack("599 0123",      JTTY_PROFILE_UNKNOWN,      2, "599 0123",      JTTY_ATOM_EXCH_NUM);
    check_pack("599 001",       JTTY_PROFILE_FIELD_DAY,    2, "599 001",       JTTY_ATOM_EXCH_NUM);
    check_pack("599 05",        JTTY_PROFILE_FIELD_DAY,    2, "599 05",        JTTY_ATOM_EXCH_NUM);
    check_pack("599 001",       JTTY_PROFILE_RTTY_ROUNDUP, 1, "599 001",       JTTY_ATOM_EXCH_NUM);
    check_pack("K1ABC 599 001", JTTY_PROFILE_RTTY_ROUNDUP, 2, "K1ABC 599 001", JTTY_ATOM_CALL);
    check_pack("599 05",        JTTY_PROFILE_RTTY_ROUNDUP, 1, "599 005",       JTTY_ATOM_EXCH_NUM);
    check_pack("599 0123",      JTTY_PROFILE_RTTY_ROUNDUP, 1, "599 123",       JTTY_ATOM_EXCH_NUM);
    check_pack("599 BRUCE",     JTTY_PROFILE_UNKNOWN,      2, "599 BRUCE",     JTTY_ATOM_EXCH_NUM);
    check_pack("599 BRUCE",     JTTY_PROFILE_RTTY_ROUNDUP, 2, "599 BRUCE",     JTTY_ATOM_EXCH_NUM);

    /* Verify RTTY Roundup tie-breaking: SERIAL beats GENERIC_NUMERIC, STATE_PROVINCE beats GENERIC_QTH */
    {
        uint64_t frames[JTTY_MAX_FRAMES];
        size_t count = 0;
        jtty_atom_t dec;

        CHECK(jtty_pack_text("599 123", JTTY_PROFILE_RTTY_ROUNDUP, frames, JTTY_MAX_FRAMES, &count, NULL, 0) == JTTY_OK, "pack RTTY 599 123");
        CHECK(count == 1 && frames[0] == 0x20007B009ULL, "RTTY 599 123 exact vector");

        CHECK(jtty_pack_text("599 123", JTTY_PROFILE_UNKNOWN, frames, JTTY_MAX_FRAMES, &count, NULL, 0) == JTTY_OK, "pack UNK 599 123");
        CHECK(count == 1 && jtty_decode_frame(frames[0], &dec) == JTTY_OK &&
              dec.type == JTTY_ATOM_EXCH_NUM && dec.u.exch_num.kind == JTTY_NUM_GENERIC_NUMERIC,
              "Unknown 599 123 uses GENERIC_NUMERIC");

        CHECK(jtty_pack_text("599 CA", JTTY_PROFILE_RTTY_ROUNDUP, frames, JTTY_MAX_FRAMES, &count, NULL, 0) == JTTY_OK, "pack RTTY 599 CA");
        CHECK(count == 1 && frames[0] == 0x2001BA019ULL, "RTTY 599 CA exact vector");

        CHECK(jtty_pack_text("599 CA", JTTY_PROFILE_UNKNOWN, frames, JTTY_MAX_FRAMES, &count, NULL, 0) == JTTY_OK, "pack UNK 599 CA");
        CHECK(count == 1 && jtty_decode_frame(frames[0], &dec) == JTTY_OK &&
              dec.type == JTTY_ATOM_EXCH_LOC && dec.u.exch_loc.kind == JTTY_LOC_GENERIC_QTH,
              "Unknown 599 CA uses GENERIC_QTH");
    }

    /* Bare digits under RTTY Roundup retain spelling (never inferred as SERIAL) */
    check_pack("05", JTTY_PROFILE_RTTY_ROUNDUP, 1, "05", JTTY_ATOM_TEXT5);

    /* RTTY Roundup unsupported decimal tokens (>6 digits or >131071) keep spelling:
     * "599 0000001" (11 chars) -> 3 frames (GENERIC_NUMERIC 599 + 2 TEXT5);
     * "599 131072" (10 chars) -> 2 TEXT5 frames (optimal over 3 frames with GENERIC_NUMERIC 599). */
    check_pack("599 0000001", JTTY_PROFILE_RTTY_ROUNDUP, 3, "599 0000001", JTTY_ATOM_EXCH_NUM);
    check_pack("599 131072",  JTTY_PROFILE_RTTY_ROUNDUP, 2, "599 131072",  JTTY_ATOM_TEXT5);

    /* RTTY Roundup canonical result exceeding 80 chars is rejected rather than truncated */
    {
        /* 14 copies of "599 5" separated by spaces = 14*5 + 13 = 83 -> wait 13 copies = 77 chars,
         * each "5" expands by +2 -> 77 + 26 = 103 > 80! */
        const char *long_rtty =
            "599 5 599 5 599 5 599 5 599 5 599 5 599 5 599 5 599 5 599 5 599 5 599 5 599 5";
        uint64_t frames[JTTY_MAX_FRAMES];
        size_t count = 0;
        CHECK(jtty_pack_text(long_rtty, JTTY_PROFILE_RTTY_ROUNDUP, frames, JTTY_MAX_FRAMES,
                             &count, NULL, 0) == JTTY_ERR_TOO_LONG,
              "RTTY canonical >80 chars rejected");
    }

    /* Text normalization: lowercase, repeated spaces, unsupported chars -> '#', 80-char truncation */
    check_pack("  hello   world~  ", JTTY_PROFILE_UNKNOWN, 3, "HELLO WORLD#", JTTY_ATOM_TEXT5);
    check_pack("TEST K1ABC", JTTY_PROFILE_UNKNOWN, 2, "TEST K1ABC", JTTY_ATOM_TEXT5);
    check_pack("K1ABC QSO B4 TU", JTTY_PROFILE_UNKNOWN, 3, "K1ABC QSO B4 TU", JTTY_ATOM_CALL);
    check_pack("TU NOW K1ABC 599 05", JTTY_PROFILE_RTTY_ROUNDUP, 2, "TU NOW K1ABC 599 005", JTTY_ATOM_CALL);
}

/* 6. Native function keys (NativeMacro contract) */
static void test_native_macros(void) {
    jtty_macro_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.profile = JTTY_PROFILE_UNKNOWN;
    ctx.my_call = "K1ABC";
    ctx.his_call = "W2XYZ";
    ctx.queue_call = "N3DEF";
    ctx.my_grid = "FN42";
    ctx.exchange = "123";
    ctx.serial_num = 123;
    ctx.has_serial_num = true;

    uint64_t frames[JTTY_MAX_FRAMES];
    size_t count = 0;
    char rendered[JTTY_MAX_TEXT_LEN + 1];

    /* F1..F8 */
    CHECK(jtty_compile_native_macro("  cq   %m   cq ", &ctx, frames, JTTY_MAX_FRAMES, &count, rendered, sizeof(rendered)) == JTTY_OK &&
          count == 1 && frames[0] == 0x026F78D41ULL && strcmp(rendered, "CQ K1ABC CQ") == 0, "F1");
    CHECK(jtty_compile_native_macro("%H %E", &ctx, frames, JTTY_MAX_FRAMES, &count, rendered, sizeof(rendered)) == JTTY_OK &&
          count == 2 && strcmp(rendered, "W2XYZ 599 123") == 0, "F2");
    CHECK(jtty_compile_native_macro("%H TU CQ %M CQ", &ctx, frames, JTTY_MAX_FRAMES, &count, rendered, sizeof(rendered)) == JTTY_OK &&
          count == 2 && strcmp(rendered, "W2XYZ TU CQ K1ABC CQ") == 0, "F3");
    CHECK(jtty_compile_native_macro("%M", &ctx, frames, JTTY_MAX_FRAMES, &count, rendered, sizeof(rendered)) == JTTY_OK &&
          count == 1 && strcmp(rendered, "K1ABC") == 0, "F4");
    CHECK(jtty_compile_native_macro("%H", &ctx, frames, JTTY_MAX_FRAMES, &count, rendered, sizeof(rendered)) == JTTY_OK &&
          count == 1 && strcmp(rendered, "W2XYZ") == 0, "F5");
    CHECK(jtty_compile_native_macro("TU NOW %Q %E", &ctx, frames, JTTY_MAX_FRAMES, &count, rendered, sizeof(rendered)) == JTTY_OK &&
          count == 2 && strcmp(rendered, "TU NOW N3DEF 599 123") == 0, "F6");
    CHECK(jtty_compile_native_macro("%H AGN?", &ctx, frames, JTTY_MAX_FRAMES, &count, rendered, sizeof(rendered)) == JTTY_OK &&
          count == 1 && strcmp(rendered, "W2XYZ AGN?") == 0, "F7");
    CHECK(jtty_compile_native_macro("%E", &ctx, frames, JTTY_MAX_FRAMES, &count, rendered, sizeof(rendered)) == JTTY_OK &&
          count == 1 && frames[0] == 0x20007B009ULL && strcmp(rendered, "599 123") == 0, "F8");

    /* %G and 599 %G */
    CHECK(jtty_compile_native_macro("%G", &ctx, frames, JTTY_MAX_FRAMES, &count, rendered, sizeof(rendered)) == JTTY_OK &&
          count == 1 && frames[0] == 0x04A198049ULL && strcmp(rendered, "FN42") == 0, "%%G");
    CHECK(jtty_compile_native_macro("599 %G", &ctx, frames, JTTY_MAX_FRAMES, &count, rendered, sizeof(rendered)) == JTTY_OK &&
          count == 1 && strcmp(rendered, "599 FN42") == 0, "599 %%G");

    /* Control phrase direct match */
    CHECK(jtty_compile_native_macro("  agn? ", &ctx, frames, JTTY_MAX_FRAMES, &count, rendered, sizeof(rendered)) == JTTY_OK &&
          count == 1 && frames[0] == 0x000000049ULL, "CONTROL AGN?");

    /* Legacy migration */
    char mig[64];
    CHECK(jtty_migrate_legacy_template("%H 599 %N", mig, sizeof(mig)) && strcmp(mig, "%H %E") == 0, "mig F2");
    CHECK(jtty_migrate_legacy_template("TU NOW %Q 599 %N", mig, sizeof(mig)) && strcmp(mig, "TU NOW %Q %E") == 0, "mig F6");
    CHECK(jtty_migrate_legacy_template("599 %N", mig, sizeof(mig)) && strcmp(mig, "%E") == 0, "mig F8");
    CHECK(!jtty_migrate_legacy_template("5NN %N", mig, sizeof(mig)), "edited variant not migrated");

    /* Field Day & RTTY profiles in %E */
    ctx.profile = JTTY_PROFILE_FIELD_DAY;
    ctx.exchange = "1D EMA";
    CHECK(jtty_compile_native_macro("%E", &ctx, frames, JTTY_MAX_FRAMES, &count, rendered, sizeof(rendered)) == JTTY_OK &&
          count == 1 && frames[0] == 0x082C58029ULL && strcmp(rendered, "1D EMA") == 0, "FD %%E");

    ctx.profile = JTTY_PROFILE_RTTY_ROUNDUP;
    ctx.exchange = "CA";
    CHECK(jtty_compile_native_macro("%E", &ctx, frames, JTTY_MAX_FRAMES, &count, rendered, sizeof(rendered)) == JTTY_OK &&
          count == 1 && frames[0] == 0x2001BA019ULL && strcmp(rendered, "599 CA") == 0, "RTTY STATE %%E");

    /* Invalid runtime call/exchange/grid in recognized template MUST be rejected (never literal fallback) */
    ctx.my_call = "BAD/CALL";
    CHECK(jtty_compile_native_macro("CQ %M CQ", &ctx, frames, JTTY_MAX_FRAMES, &count, rendered, sizeof(rendered)) != JTTY_OK,
          "invalid call in native template rejected");
    ctx.my_call = "K1ABC";
    ctx.my_grid = "ZZ99";
    CHECK(jtty_compile_native_macro("%G", &ctx, frames, JTTY_MAX_FRAMES, &count, rendered, sizeof(rendered)) != JTTY_OK,
          "invalid grid in native template rejected");

    /* Customized unrecognized template expands placeholders and uses automatic packing */
    ctx.profile = JTTY_PROFILE_UNKNOWN;
    ctx.exchange = "123";
    CHECK(jtty_compile_native_macro("TEST %M %E", &ctx, frames, JTTY_MAX_FRAMES, &count, rendered, sizeof(rendered)) == JTTY_OK &&
          strcmp(rendered, "TEST K1ABC 599 123") == 0, "custom template literal fallback");
}

/* 7. Tagged N1MM TXTEXT */
static void test_n1mm(void) {
    uint64_t frames[JTTY_MAX_FRAMES];
    size_t count = 0;
    char rendered[JTTY_MAX_TEXT_LEN + 1];

    /* All 11 assigned actions */
    CHECK(jtty_compile_n1mm("  [[jtty:cq]] k1abc ", JTTY_PROFILE_UNKNOWN, frames, JTTY_MAX_FRAMES, &count, rendered, sizeof(rendered)) == JTTY_OK &&
          count == 1 && frames[0] == 0x026F78D41ULL, "N1MM CQ");
    CHECK(jtty_compile_n1mm("[[JTTY:CALL_EXCH]]W2XYZ 123", JTTY_PROFILE_UNKNOWN, frames, JTTY_MAX_FRAMES, &count, rendered, sizeof(rendered)) == JTTY_OK &&
          count == 2 && strcmp(rendered, "W2XYZ 599 123") == 0, "N1MM CALL_EXCH");
    CHECK(jtty_compile_n1mm("[[JTTY:CALL_TU_CQ]]W2XYZ K1ABC", JTTY_PROFILE_UNKNOWN, frames, JTTY_MAX_FRAMES, &count, rendered, sizeof(rendered)) == JTTY_OK &&
          count == 2 && strcmp(rendered, "W2XYZ TU CQ K1ABC CQ") == 0, "N1MM CALL_TU_CQ");
    CHECK(jtty_compile_n1mm("[[JTTY:MYCALL]]K1ABC", JTTY_PROFILE_UNKNOWN, frames, JTTY_MAX_FRAMES, &count, rendered, sizeof(rendered)) == JTTY_OK &&
          count == 1 && strcmp(rendered, "K1ABC") == 0, "N1MM MYCALL");
    CHECK(jtty_compile_n1mm("[[JTTY:HISCALL]]W2XYZ", JTTY_PROFILE_UNKNOWN, frames, JTTY_MAX_FRAMES, &count, rendered, sizeof(rendered)) == JTTY_OK &&
          count == 1 && strcmp(rendered, "W2XYZ") == 0, "N1MM HISCALL");
    CHECK(jtty_compile_n1mm("[[JTTY:TU_NOW_EXCH]]W2XYZ 1D EMA", JTTY_PROFILE_FIELD_DAY, frames, JTTY_MAX_FRAMES, &count, rendered, sizeof(rendered)) == JTTY_OK &&
          count == 2 && strcmp(rendered, "TU NOW W2XYZ 1D EMA") == 0, "N1MM TU_NOW_EXCH FD");
    CHECK(jtty_compile_n1mm("[[JTTY:CALL_MY]]W2XYZ K1ABC", JTTY_PROFILE_UNKNOWN, frames, JTTY_MAX_FRAMES, &count, rendered, sizeof(rendered)) == JTTY_OK &&
          count == 2 && strcmp(rendered, "W2XYZ K1ABC") == 0, "N1MM CALL_MY");
    CHECK(jtty_compile_n1mm("[[JTTY:CALL_TU_MY]]W2XYZ K1ABC", JTTY_PROFILE_UNKNOWN, frames, JTTY_MAX_FRAMES, &count, rendered, sizeof(rendered)) == JTTY_OK &&
          count == 2 && strcmp(rendered, "W2XYZ TU K1ABC") == 0, "N1MM CALL_TU_MY");
    CHECK(jtty_compile_n1mm("[[JTTY:EXCH]]CA", JTTY_PROFILE_RTTY_ROUNDUP, frames, JTTY_MAX_FRAMES, &count, rendered, sizeof(rendered)) == JTTY_OK &&
          count == 1 && frames[0] == 0x2001BA019ULL, "N1MM EXCH RTTY CA");
    /* RTTY "DX" in tagged N1MM is a 2-letter STATE_PROVINCE location, NOT a serial sentinel */
    CHECK(jtty_compile_n1mm("[[JTTY:EXCH]]DX", JTTY_PROFILE_RTTY_ROUNDUP, frames, JTTY_MAX_FRAMES, &count, rendered, sizeof(rendered)) == JTTY_OK &&
          count == 1 && strcmp(rendered, "599 DX") == 0, "N1MM EXCH RTTY DX location");
    /* "#" sentinel does NOT apply in tagged N1MM */
    CHECK(jtty_compile_n1mm("[[JTTY:EXCH]]#", JTTY_PROFILE_RTTY_ROUNDUP, frames, JTTY_MAX_FRAMES, &count, rendered, sizeof(rendered)) != JTTY_OK,
          "N1MM EXCH # rejected");
    CHECK(jtty_compile_n1mm("[[JTTY:GRID]]FN42", JTTY_PROFILE_UNKNOWN, frames, JTTY_MAX_FRAMES, &count, rendered, sizeof(rendered)) == JTTY_OK &&
          count == 1 && frames[0] == 0x04A198049ULL, "N1MM GRID");
    CHECK(jtty_compile_n1mm("[[JTTY:CONTROL]]qsl tu", JTTY_PROFILE_UNKNOWN, frames, JTTY_MAX_FRAMES, &count, rendered, sizeof(rendered)) == JTTY_OK &&
          count == 1 && strcmp(rendered, "QSL TU") == 0, "N1MM CONTROL");

    /* Malformed / unknown leading tags MUST be rejected */
    CHECK(jtty_compile_n1mm("[[JTTY:BOGUS]]K1ABC", JTTY_PROFILE_UNKNOWN, frames, JTTY_MAX_FRAMES, &count, rendered, sizeof(rendered)) != JTTY_OK, "unknown action");
    CHECK(jtty_compile_n1mm("[[JTTY]]K1ABC", JTTY_PROFILE_UNKNOWN, frames, JTTY_MAX_FRAMES, &count, rendered, sizeof(rendered)) != JTTY_OK, "missing colon");
    CHECK(jtty_compile_n1mm("[[JTTY:CQ]K1ABC", JTTY_PROFILE_UNKNOWN, frames, JTTY_MAX_FRAMES, &count, rendered, sizeof(rendered)) != JTTY_OK, "missing closing ]]");
    CHECK(jtty_compile_n1mm("[[JTTY:EXCH]]599 123", JTTY_PROFILE_UNKNOWN, frames, JTTY_MAX_FRAMES, &count, rendered, sizeof(rendered)) != JTTY_OK, "599 inside EXCH payload rejected");
    CHECK(jtty_compile_n1mm("[[JTTY:CONTROL]]HELLO", JTTY_PROFILE_UNKNOWN, frames, JTTY_MAX_FRAMES, &count, rendered, sizeof(rendered)) != JTTY_OK, "unregistered control rejected");

    /* Tag-shaped substring later in message has no special meaning -> literal automatic packing */
    CHECK(jtty_compile_n1mm("TEST [[JTTY:CQ]]", JTTY_PROFILE_UNKNOWN, frames, JTTY_MAX_FRAMES, &count, rendered, sizeof(rendered)) == JTTY_OK &&
          strcmp(rendered, "TEST [[JTTY:CQ]]") == 0, "mid-message tag literal");

    /* Untagged N1MM message uses automatic packing */
    CHECK(jtty_compile_n1mm("CQ K1ABC CQ", JTTY_PROFILE_UNKNOWN, frames, JTTY_MAX_FRAMES, &count, rendered, sizeof(rendered)) == JTTY_OK &&
          count == 1 && frames[0] == 0x026F78D41ULL, "untagged N1MM");
}

int main(void) {
    test_spec_vectors();
    test_call28_and_actions();
    test_struct30_and_validation();
    test_rx_accumulator();
    test_auto_packing();
    test_native_macros();
    test_n1mm();

    printf("JTTY tests: %d passed, %d failed\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
