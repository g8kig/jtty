#include "jtty.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *call_action_name(jtty_call_action_t a) {
    switch (a) {
        case JTTY_CALL_CQ:     return "CQ";
        case JTTY_CALL_ONLY:   return "CALL";
        case JTTY_CALL_TU_CQ:  return "TU/CQ";
        case JTTY_CALL_TU:     return "CALL/TU";
        case JTTY_CALL_AGN:    return "CALL/AGN";
        case JTTY_CALL_TU_NOW: return "TU NOW/CALL";
        default:               return "?";
    }
}

static const char *num_kind_name(jtty_num_kind_t k) {
    switch (k) {
        case JTTY_NUM_SERIAL:             return "SERIAL";
        case JTTY_NUM_CQ_ZONE:            return "CQ_ZONE";
        case JTTY_NUM_ITU_ZONE:           return "ITU_ZONE";
        case JTTY_NUM_AGE:                return "AGE";
        case JTTY_NUM_POWER:              return "POWER";
        case JTTY_NUM_CHECK:              return "CHECK";
        case JTTY_NUM_FIRST_LICENSE_YEAR: return "FIRST_LICENSE_YEAR";
        case JTTY_NUM_GENERIC_NUMERIC:    return "GENERIC_NUMERIC";
        default:                          return "?";
    }
}

static const char *loc_kind_name(jtty_loc_kind_t k) {
    switch (k) {
        case JTTY_LOC_STATE_PROVINCE:   return "STATE_PROVINCE";
        case JTTY_LOC_ARRL_RAC_SECTION: return "ARRL_RAC_SECTION";
        case JTTY_LOC_COUNTRY_PREFIX:   return "COUNTRY_PREFIX";
        case JTTY_LOC_GENERIC_QTH:      return "GENERIC_QTH";
        case JTTY_LOC_LOCAL_ADMIN_CODE: return "LOCAL_ADMINISTRATIVE_CODE";
        default:                        return "?";
    }
}

static void describe_atom(const jtty_atom_t *a, char *buf, size_t size) {
    switch (a->type) {
        case JTTY_ATOM_CALL:
            snprintf(buf, size, "CALL(%s, %s)", call_action_name(a->u.call.action), a->u.call.call);
            break;
        case JTTY_ATOM_EXCH_NUM:
            snprintf(buf, size, "EXCH_NUM(%s, %s, %" PRIu32 ")",
                     a->u.exch_num.role ? "full" : "field-only",
                     num_kind_name(a->u.exch_num.kind), a->u.exch_num.value);
            break;
        case JTTY_ATOM_EXCH_LOC:
            snprintf(buf, size, "EXCH_LOC(%s, %s, %s)",
                     a->u.exch_loc.role ? "full" : "field-only",
                     loc_kind_name(a->u.exch_loc.kind), a->u.exch_loc.token);
            break;
        case JTTY_ATOM_ZONE_LOC3:
            snprintf(buf, size, "ZONE_LOC3(%02u, %s)",
                     (unsigned)a->u.zone_loc3.cq_zone, a->u.zone_loc3.token);
            break;
        case JTTY_ATOM_CLASS_SECTION:
            snprintf(buf, size, "CLASS_SECTION(%u%c %s)",
                     (unsigned)a->u.class_section.count, a->u.class_section.class_letter,
                     jtty_arrl_section_name(a->u.class_section.section_id));
            break;
        case JTTY_ATOM_EXCH_NUM_TIME:
            snprintf(buf, size, "EXCH_NUM_TIME(%s, %03u, %02u%02u)",
                     a->u.exch_num_time.role ? "full" : "field-only",
                     (unsigned)a->u.exch_num_time.serial,
                     (unsigned)(a->u.exch_num_time.minute_of_day / 60U),
                     (unsigned)(a->u.exch_num_time.minute_of_day % 60U));
            break;
        case JTTY_ATOM_CONTROL:
            snprintf(buf, size, "CONTROL(%u: %s)",
                     (unsigned)a->u.control.phrase_id,
                     jtty_control_phrase_name(a->u.control.phrase_id));
            break;
        case JTTY_ATOM_GRID4:
            snprintf(buf, size, "GRID4(%s, %s)",
                     a->u.grid4.role ? "full" : "field-only", a->u.grid4.grid);
            break;
        case JTTY_ATOM_TEXT5:
            snprintf(buf, size, "TEXT5(\"%s\")", a->u.text5.chars);
            break;
    }
}

static void print_frames(const uint64_t *frames, size_t count) {
    for (size_t i = 0; i < count; ++i) {
        char bits[35];
        jtty_format_frame_bits(frames[i], bits);
        jtty_atom_t atom;
        char desc[96] = "INVALID";
        char rendered[32] = "";
        if (jtty_decode_frame(frames[i], &atom) == JTTY_OK) {
            describe_atom(&atom, desc, sizeof(desc));
            jtty_render_atom(&atom, rendered, sizeof(rendered));
        }
        printf("  [%zu] %s  0x%09" PRIX64 "  %-36s  EOM=%d  \"%s\"\n",
               i, bits, frames[i], desc, (int)(frames[i] & 1ULL), rendered);
    }
}

static bool parse_frame_arg(const char *arg, uint64_t *out_frame) {
    size_t len = strlen(arg);
    if (len == 34) {
        bool all_bin = true;
        uint64_t v = 0;
        for (size_t i = 0; i < 34; ++i) {
            if (arg[i] == '0') {
                v = (v << 1);
            } else if (arg[i] == '1') {
                v = (v << 1) | 1ULL;
            } else {
                all_bin = false;
                break;
            }
        }
        if (all_bin) {
            *out_frame = v;
            return true;
        }
    }
    char *end = NULL;
    unsigned long long v = strtoull(arg, &end, 16);
    if (end == arg || *end != '\0') {
        return false;
    }
    *out_frame = (uint64_t)v;
    return true;
}

static void usage(const char *prog) {
    fprintf(stderr,
            "Usage:\n"
            "  %s encode [--exchange-profile=unknown|field-day|rtty-roundup] <message>\n"
            "  %s decode <hex_or_34bit_binary_frame>...\n"
            "  %s n1mm [--exchange-profile=unknown|field-day|rtty-roundup] <txtext>\n"
            "  %s macro [--exchange-profile=...] [--my=CALL] [--his=CALL] [--queue=CALL]\n"
            "           [--grid=GRID4] [--exch=EXCH] [--serial=N] <template>\n",
            prog, prog, prog, prog);
}

int main(int argc, char **argv) {
    if (argc < 2) {
        usage(argv[0]);
        return 1;
    }

    const char *cmd = argv[1];

    if (strcmp(cmd, "encode") == 0 || strcmp(cmd, "n1mm") == 0) {
        jtty_profile_t profile = JTTY_PROFILE_UNKNOWN;
        int idx = 2;
        if (idx < argc && strncmp(argv[idx], "--exchange-profile=", 19) == 0) {
            if (jtty_parse_profile(argv[idx] + 19, &profile) != JTTY_OK) {
                fprintf(stderr, "Error: invalid exchange profile '%s'\n", argv[idx] + 19);
                return 1;
            }
            ++idx;
        }
        if (idx >= argc) {
            usage(argv[0]);
            return 1;
        }

        /* Join remaining args with spaces */
        char input[512];
        input[0] = '\0';
        size_t w = 0;
        for (int i = idx; i < argc; ++i) {
            if (i > idx && w + 1 < sizeof(input)) {
                input[w++] = ' ';
            }
            size_t alen = strlen(argv[i]);
            if (w + alen >= sizeof(input)) {
                alen = sizeof(input) - 1 - w;
            }
            memcpy(input + w, argv[i], alen);
            w += alen;
            input[w] = '\0';
        }

        uint64_t frames[JTTY_MAX_FRAMES];
        size_t count = 0;
        char canonical[JTTY_MAX_TEXT_LEN + 1];
        jtty_err_t err;
        if (strcmp(cmd, "encode") == 0) {
            err = jtty_pack_text(input, profile, frames, JTTY_MAX_FRAMES, &count,
                                 canonical, sizeof(canonical));
        } else {
            err = jtty_compile_n1mm(input, profile, frames, JTTY_MAX_FRAMES, &count,
                                    canonical, sizeof(canonical));
        }
        if (err != JTTY_OK) {
            fprintf(stderr, "Error: %s\n", jtty_err_str(err));
            return 1;
        }

        printf("Canonical: %s\n", canonical);
        printf("Frames (%zu):\n", count);
        print_frames(frames, count);
        return 0;
    }

    if (strcmp(cmd, "decode") == 0) {
        if (argc < 3) {
            usage(argv[0]);
            return 1;
        }
        size_t n = (size_t)(argc - 2);
        if (n > 64) {
            fprintf(stderr, "Error: too many frames\n");
            return 1;
        }
        uint64_t frames[64];
        for (size_t i = 0; i < n; ++i) {
            if (!parse_frame_arg(argv[2 + i], &frames[i])) {
                fprintf(stderr, "Error: cannot parse frame '%s'\n", argv[2 + i]);
                return 1;
            }
        }
        char msg[JTTY_MAX_TEXT_LEN + 1];
        jtty_err_t err = jtty_decode_frames(frames, n, msg, sizeof(msg));
        if (err != JTTY_OK) {
            fprintf(stderr, "Error: %s\n", jtty_err_str(err));
            return 1;
        }
        printf("Frames (%zu):\n", n);
        print_frames(frames, n);
        printf("Message: %s\n", msg);
        return 0;
    }

    if (strcmp(cmd, "macro") == 0) {
        jtty_macro_ctx_t ctx;
        memset(&ctx, 0, sizeof(ctx));
        int idx = 2;
        while (idx < argc && strncmp(argv[idx], "--", 2) == 0) {
            const char *opt = argv[idx];
            if (strncmp(opt, "--exchange-profile=", 19) == 0) {
                if (jtty_parse_profile(opt + 19, &ctx.profile) != JTTY_OK) {
                    fprintf(stderr, "Error: invalid exchange profile '%s'\n", opt + 19);
                    return 1;
                }
            } else if (strncmp(opt, "--my=", 5) == 0) {
                ctx.my_call = opt + 5;
            } else if (strncmp(opt, "--his=", 6) == 0) {
                ctx.his_call = opt + 6;
            } else if (strncmp(opt, "--queue=", 8) == 0) {
                ctx.queue_call = opt + 8;
            } else if (strncmp(opt, "--grid=", 7) == 0) {
                ctx.my_grid = opt + 7;
            } else if (strncmp(opt, "--exch=", 7) == 0) {
                ctx.exchange = opt + 7;
            } else if (strncmp(opt, "--serial=", 9) == 0) {
                ctx.serial_num = (uint32_t)strtoul(opt + 9, NULL, 10);
                ctx.has_serial_num = true;
            } else {
                fprintf(stderr, "Error: unknown option '%s'\n", opt);
                return 1;
            }
            ++idx;
        }
        if (idx >= argc) {
            usage(argv[0]);
            return 1;
        }

        uint64_t frames[JTTY_MAX_FRAMES];
        size_t count = 0;
        char rendered[JTTY_MAX_TEXT_LEN + 1];
        jtty_err_t err = jtty_compile_native_macro(argv[idx], &ctx,
                                                   frames, JTTY_MAX_FRAMES, &count,
                                                   rendered, sizeof(rendered));
        if (err != JTTY_OK) {
            fprintf(stderr, "Error: %s\n", jtty_err_str(err));
            return 1;
        }
        printf("Rendered: %s\n", rendered);
        printf("Frames (%zu):\n", count);
        print_frames(frames, count);
        return 0;
    }

    usage(argv[0]);
    return 1;
}
