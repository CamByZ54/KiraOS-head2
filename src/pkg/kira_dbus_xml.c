#include "kira_dbus_xml.h"

#include <stdio.h>
#include <string.h>

/* Internal streaming lexer/parser states */
typedef enum {
    DXML_ST_TEXT = 0,
    DXML_ST_TAG_START,
    DXML_ST_PI,
    DXML_ST_BANG,
    DXML_ST_COMMENT_DASH1,
    DXML_ST_COMMENT_BODY,
    DXML_ST_DOCTYPE,
    DXML_ST_CDATA_OPEN,
    DXML_ST_CDATA_BODY,
    DXML_ST_OPEN_TAG_NAME,
    DXML_ST_TAG_WS,
    DXML_ST_SELF_CLOSE_GT,
    DXML_ST_ATTR_NAME,
    DXML_ST_ATTR_AFTER_NAME,
    DXML_ST_ATTR_EQ,
    DXML_ST_ATTR_VAL,
    DXML_ST_CLOSE_TAG_NAME,
    DXML_ST_CLOSE_TAG_WS
} kira_dxml_state_t;

static bool dxml_is_ws(char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

static bool dxml_is_name_start(char c) {
    return (c >= 'A' && c <= 'Z') ||
           (c >= 'a' && c <= 'z') ||
           c == '_' || c == ':';
}

static bool dxml_is_name_char(char c) {
    return dxml_is_name_start(c) ||
           (c >= '0' && c <= '9') ||
           c == '-' || c == '.';
}

static void dxml_set_error(kira_dxml_parser_t *p,
                           kira_dxml_status_t st,
                           const char *msg) {
    if (p->status == KIRA_DXML_OK) {
        p->status = st;
        (void)snprintf(p->error_msg, sizeof(p->error_msg),
                       "line %u col %u: %s", p->line, p->col, msg);
    }
}

static void dxml_copy_str(char *dst, size_t dst_size, const char *src) {
    size_t len;
    if (dst_size == 0U) {
        return;
    }
    len = strlen(src);
    if (len >= dst_size) {
        len = dst_size - 1U;
    }
    memcpy(dst, src, len);
    dst[len] = '\0';
}

static bool dxml_append_str(char *dst, size_t dst_size, const char *src) {
    size_t cur = strlen(dst);
    size_t add = strlen(src);
    if (cur + add >= dst_size) {
        return false;
    }
    memcpy(dst + cur, src, add + 1U);
    return true;
}

static bool dxml_parse_u32(const char *s, uint32_t *out) {
    uint32_t val = 0U;
    if (out == NULL) {
        return false;
    }
    if (s == NULL || *s == '\0') {
        *out = 0U;
        return true;
    }
    while (*s != '\0') {
        uint32_t digit;
        if (*s < '0' || *s > '9') {
            return false;
        }
        digit = (uint32_t)(*s - '0');
        if (val > (UINT32_MAX - digit) / 10U) {
            return false;
        }
        val = (val * 10U) + digit;
        s++;
    }
    *out = val;
    return true;
}

static void dxml_reset_pending_attrs(kira_dxml_parser_t *p) {
    p->pending_name[0] = '\0';
    p->pending_type[0] = '\0';
    p->pending_dir[0] = '\0';
    p->pending_iface[0] = '\0';
    p->pending_version[0] = '\0';
    p->pending_since[0] = '\0';
    p->pending_allow_null = false;
    p->has_pending_dir = false;
}

static void dxml_commit_attr(kira_dxml_parser_t *p) {
    p->attr_name[p->attr_name_len] = '\0';
    p->attr_val[p->attr_val_len] = '\0';

    if (strcmp(p->attr_name, "name") == 0) {
        dxml_copy_str(p->pending_name, sizeof(p->pending_name), p->attr_val);
    } else if (strcmp(p->attr_name, "type") == 0) {
        dxml_copy_str(p->pending_type, sizeof(p->pending_type), p->attr_val);
    } else if (strcmp(p->attr_name, "direction") == 0) {
        dxml_copy_str(p->pending_dir, sizeof(p->pending_dir), p->attr_val);
        p->has_pending_dir = true;
    } else if (strcmp(p->attr_name, "interface") == 0) {
        dxml_copy_str(p->pending_iface, sizeof(p->pending_iface), p->attr_val);
    } else if (strcmp(p->attr_name, "version") == 0) {
        if (p->attr_val_len >= sizeof(p->pending_version)) {
            dxml_copy_str(p->pending_version, sizeof(p->pending_version), "!");
        } else {
            dxml_copy_str(p->pending_version, sizeof(p->pending_version), p->attr_val);
        }
    } else if (strcmp(p->attr_name, "since") == 0) {
        if (p->attr_val_len >= sizeof(p->pending_since)) {
            dxml_copy_str(p->pending_since, sizeof(p->pending_since), "!");
        } else {
            dxml_copy_str(p->pending_since, sizeof(p->pending_since), p->attr_val);
        }
    } else if (strcmp(p->attr_name, "allow-null") == 0) {
        p->pending_allow_null = (strcmp(p->attr_val, "true") == 0);
    }
}

static bool dxml_append_arg_sig(char *sig_buf,
                                size_t sig_size,
                                kira_dxml_member_kind_t kind,
                                const char *type_str,
                                bool allow_null) {
    if (type_str[0] == '\0') {
        return true;
    }

    if (kind == KIRA_DXML_MEMBER_REQUEST || kind == KIRA_DXML_MEMBER_EVENT) {
        const char *wl_code = NULL;
        bool nullable_type = false;

        if (strcmp(type_str, "int") == 0) {
            wl_code = "i";
        } else if (strcmp(type_str, "uint") == 0) {
            wl_code = "u";
        } else if (strcmp(type_str, "fixed") == 0) {
            wl_code = "f";
        } else if (strcmp(type_str, "string") == 0) {
            wl_code = "s";
            nullable_type = true;
        } else if (strcmp(type_str, "object") == 0) {
            wl_code = "o";
            nullable_type = true;
        } else if (strcmp(type_str, "new_id") == 0) {
            wl_code = "n";
        } else if (strcmp(type_str, "array") == 0) {
            wl_code = "a";
            nullable_type = true;
        } else if (strcmp(type_str, "fd") == 0) {
            wl_code = "h";
        }

        if (wl_code != NULL) {
            if (allow_null && nullable_type) {
                if (!dxml_append_str(sig_buf, sig_size, "?")) {
                    return false;
                }
            }
            return dxml_append_str(sig_buf, sig_size, wl_code);
        }
    }

    return dxml_append_str(sig_buf, sig_size, type_str);
}

static kira_dxml_status_t dxml_handle_open_tag(kira_dxml_parser_t *p) {
    p->tag_name[p->tag_len] = '\0';

    if (!p->self_closing) {
        if (p->depth >= KIRA_DXML_MAX_DEPTH) {
            dxml_set_error(p, KIRA_DXML_ERR_LIMIT_EXCEEDED, "XML nesting depth exceeded");
            return p->status;
        }
        dxml_copy_str(p->stack[p->depth], sizeof(p->stack[p->depth]), p->tag_name);
        p->depth++;
    }

    if (strcmp(p->tag_name, "protocol") == 0 || strcmp(p->tag_name, "node") == 0) {
        if (p->doc->protocol_name[0] == '\0' && p->pending_name[0] != '\0') {
            dxml_copy_str(p->doc->protocol_name, sizeof(p->doc->protocol_name),
                          p->pending_name);
        }
    } else if (strcmp(p->tag_name, "interface") == 0) {
        kira_dxml_interface_t *iface;
        uint32_t version = 0U;

        if (p->cur_iface_idx >= 0) {
            dxml_set_error(p, KIRA_DXML_ERR_SYNTAX, "nested <interface> element");
            return p->status;
        }
        if (p->doc->interface_count >= KIRA_DXML_MAX_INTERFACES) {
            dxml_set_error(p, KIRA_DXML_ERR_LIMIT_EXCEEDED, "max interfaces exceeded");
            return p->status;
        }
        if (!dxml_parse_u32(p->pending_version, &version)) {
            dxml_set_error(p, KIRA_DXML_ERR_SYNTAX, "invalid interface version");
            return p->status;
        }
        iface = &p->doc->interfaces[p->doc->interface_count];
        memset(iface, 0, sizeof(*iface));
        dxml_copy_str(iface->name, sizeof(iface->name), p->pending_name);
        iface->version = version;
        if (!p->self_closing) {
            p->cur_iface_idx = (int32_t)p->doc->interface_count;
            p->cur_member_idx = -1;
        }
        p->doc->interface_count++;
    } else if (strcmp(p->tag_name, "method") == 0 ||
               strcmp(p->tag_name, "signal") == 0 ||
               strcmp(p->tag_name, "request") == 0 ||
               strcmp(p->tag_name, "event") == 0) {
        if (p->cur_member_idx >= 0) {
            dxml_set_error(p, KIRA_DXML_ERR_SYNTAX, "nested member element");
            return p->status;
        }
        if (p->cur_iface_idx >= 0) {
            kira_dxml_interface_t *iface = &p->doc->interfaces[p->cur_iface_idx];
            kira_dxml_member_t *mem;
            kira_dxml_member_kind_t kind;
            uint32_t opcode = 0U;
            uint32_t since = 0U;

            if (iface->member_count >= KIRA_DXML_MAX_MEMBERS) {
                dxml_set_error(p, KIRA_DXML_ERR_LIMIT_EXCEEDED, "max members exceeded");
                return p->status;
            }
            if (!dxml_parse_u32(p->pending_since, &since)) {
                dxml_set_error(p, KIRA_DXML_ERR_SYNTAX, "invalid member since version");
                return p->status;
            }

            if (strcmp(p->tag_name, "method") == 0) {
                kind = KIRA_DXML_MEMBER_METHOD;
                opcode = iface->method_count++;
            } else if (strcmp(p->tag_name, "signal") == 0) {
                kind = KIRA_DXML_MEMBER_SIGNAL;
                opcode = iface->signal_count++;
            } else if (strcmp(p->tag_name, "request") == 0) {
                kind = KIRA_DXML_MEMBER_REQUEST;
                opcode = iface->request_count++;
            } else {
                kind = KIRA_DXML_MEMBER_EVENT;
                opcode = iface->event_count++;
            }

            mem = &iface->members[iface->member_count];
            memset(mem, 0, sizeof(*mem));
            dxml_copy_str(mem->name, sizeof(mem->name), p->pending_name);
            mem->kind = kind;
            mem->since = since;
            mem->opcode = opcode;

            if (!p->self_closing) {
                p->cur_member_idx = (int32_t)iface->member_count;
            }
            iface->member_count++;
        }
    } else if (strcmp(p->tag_name, "arg") == 0) {
        if (p->cur_iface_idx >= 0 && p->cur_member_idx >= 0) {
            kira_dxml_interface_t *iface = &p->doc->interfaces[p->cur_iface_idx];
            kira_dxml_member_t *mem = &iface->members[p->cur_member_idx];
            kira_dxml_arg_t *arg;
            kira_dxml_arg_dir_t dir;
            char *target_sig;

            if (mem->arg_count >= KIRA_DXML_MAX_ARGS) {
                dxml_set_error(p, KIRA_DXML_ERR_LIMIT_EXCEEDED, "max args exceeded");
                return p->status;
            }

            if (p->has_pending_dir) {
                if (strcmp(p->pending_dir, "in") == 0) {
                    dir = KIRA_DXML_DIR_IN;
                } else if (strcmp(p->pending_dir, "out") == 0) {
                    dir = KIRA_DXML_DIR_OUT;
                } else {
                    dxml_set_error(p, KIRA_DXML_ERR_SYNTAX, "invalid arg direction");
                    return p->status;
                }
            } else {
                /* D-Bus signals & Wayland events default to out; methods & requests to in */
                if (mem->kind == KIRA_DXML_MEMBER_SIGNAL ||
                    mem->kind == KIRA_DXML_MEMBER_EVENT) {
                    dir = KIRA_DXML_DIR_OUT;
                } else {
                    dir = KIRA_DXML_DIR_IN;
                }
            }

            arg = &mem->args[mem->arg_count];
            memset(arg, 0, sizeof(*arg));
            dxml_copy_str(arg->name, sizeof(arg->name), p->pending_name);
            dxml_copy_str(arg->type, sizeof(arg->type), p->pending_type);
            dxml_copy_str(arg->iface, sizeof(arg->iface), p->pending_iface);
            arg->direction = dir;
            arg->allow_null = p->pending_allow_null;
            mem->arg_count++;

            target_sig = (dir == KIRA_DXML_DIR_IN) ? mem->sig_in : mem->sig_out;
            if (!dxml_append_arg_sig(target_sig, KIRA_DXML_MAX_SIG_LEN,
                                     mem->kind, arg->type, arg->allow_null)) {
                dxml_set_error(p, KIRA_DXML_ERR_TRUNCATED, "signature buffer overflow");
                return p->status;
            }
        }
    }

    return KIRA_DXML_OK;
}

static kira_dxml_status_t dxml_handle_close_tag(kira_dxml_parser_t *p) {
    p->tag_name[p->tag_len] = '\0';

    if (p->depth == 0U) {
        dxml_set_error(p, KIRA_DXML_ERR_MISMATCHED_TAG, "unexpected closing tag");
        return p->status;
    }

    if (strcmp(p->stack[p->depth - 1U], p->tag_name) != 0) {
        dxml_set_error(p, KIRA_DXML_ERR_MISMATCHED_TAG, "mismatched closing tag");
        return p->status;
    }

    p->depth--;

    if (strcmp(p->tag_name, "interface") == 0) {
        p->cur_iface_idx = -1;
        p->cur_member_idx = -1;
    } else if (strcmp(p->tag_name, "method") == 0 ||
               strcmp(p->tag_name, "signal") == 0 ||
               strcmp(p->tag_name, "request") == 0 ||
               strcmp(p->tag_name, "event") == 0) {
        p->cur_member_idx = -1;
    }

    return KIRA_DXML_OK;
}

static bool dxml_append_attr_val_char(kira_dxml_parser_t *p, char c) {
    if (p->attr_val_len + 1U >= sizeof(p->attr_val)) {
        dxml_set_error(p, KIRA_DXML_ERR_LIMIT_EXCEEDED, "attribute value length exceeded");
        return false;
    }
    p->attr_val[p->attr_val_len++] = c;
    return true;
}

static bool dxml_decode_entity(kira_dxml_parser_t *p) {
    p->entity_buf[p->entity_len] = '\0';
    if (strcmp(p->entity_buf, "amp") == 0) {
        return dxml_append_attr_val_char(p, '&');
    } else if (strcmp(p->entity_buf, "lt") == 0) {
        return dxml_append_attr_val_char(p, '<');
    } else if (strcmp(p->entity_buf, "gt") == 0) {
        return dxml_append_attr_val_char(p, '>');
    } else if (strcmp(p->entity_buf, "quot") == 0) {
        return dxml_append_attr_val_char(p, '"');
    } else if (strcmp(p->entity_buf, "apos") == 0) {
        return dxml_append_attr_val_char(p, '\'');
    } else {
        size_t i;
        if (!dxml_append_attr_val_char(p, '&')) {
            return false;
        }
        for (i = 0U; i < p->entity_len; i++) {
            if (!dxml_append_attr_val_char(p, p->entity_buf[i])) {
                return false;
            }
        }
        return dxml_append_attr_val_char(p, ';');
    }
}

kira_dxml_status_t kira_dxml_parser_init(kira_dxml_parser_t *parser,
                                         kira_dxml_doc_t *doc) {
    if (parser == NULL || doc == NULL) {
        return KIRA_DXML_ERR_INVALID_ARG;
    }

    memset(parser, 0, sizeof(*parser));
    memset(doc, 0, sizeof(*doc));

    parser->doc = doc;
    parser->state = DXML_ST_TEXT;
    parser->line = 1U;
    parser->col = 1U;
    parser->cur_iface_idx = -1;
    parser->cur_member_idx = -1;
    parser->status = KIRA_DXML_OK;

    return KIRA_DXML_OK;
}

kira_dxml_status_t kira_dxml_parser_feed(kira_dxml_parser_t *parser,
                                         const char *data,
                                         size_t len) {
    size_t i;
    static const char cdata_prefix[] = "CDATA[";

    if (parser == NULL || parser->doc == NULL || (data == NULL && len > 0U)) {
        return KIRA_DXML_ERR_INVALID_ARG;
    }
    if (parser->status != KIRA_DXML_OK) {
        return parser->status;
    }

    for (i = 0U; i < len; i++) {
        char c = data[i];

        if (parser->bytes_fed >= KIRA_DXML_MAX_INPUT_BYTES) {
            dxml_set_error(parser, KIRA_DXML_ERR_LIMIT_EXCEEDED,
                           "input byte limit exceeded");
            return parser->status;
        }
        parser->bytes_fed++;

        if (c == '\0') {
            dxml_set_error(parser, KIRA_DXML_ERR_SYNTAX,
                           "embedded NUL byte in XML stream");
            return parser->status;
        }

        if (c == '\n') {
            parser->line++;
            parser->col = 1U;
        } else {
            parser->col++;
        }

        switch ((kira_dxml_state_t)parser->state) {
        case DXML_ST_TEXT:
            if (c == '<') {
                parser->state = DXML_ST_TAG_START;
                parser->tag_len = 0U;
                parser->self_closing = false;
                dxml_reset_pending_attrs(parser);
            }
            break;

        case DXML_ST_TAG_START:
            if (c == '?') {
                parser->state = DXML_ST_PI;
                parser->pi_seen_q = false;
            } else if (c == '!') {
                parser->state = DXML_ST_BANG;
            } else if (c == '/') {
                parser->state = DXML_ST_CLOSE_TAG_NAME;
                parser->tag_len = 0U;
            } else if (dxml_is_name_start(c)) {
                parser->tag_name[0] = c;
                parser->tag_len = 1U;
                parser->state = DXML_ST_OPEN_TAG_NAME;
            } else {
                dxml_set_error(parser, KIRA_DXML_ERR_SYNTAX, "invalid character after '<'");
                return parser->status;
            }
            break;

        case DXML_ST_PI:
            if (parser->pi_seen_q && c == '>') {
                parser->doc->pi_skipped++;
                parser->state = DXML_ST_TEXT;
                parser->pi_seen_q = false;
            } else {
                parser->pi_seen_q = (c == '?');
            }
            break;

        case DXML_ST_BANG:
            if (c == '-') {
                parser->state = DXML_ST_COMMENT_DASH1;
            } else if (c == '[') {
                parser->state = DXML_ST_CDATA_OPEN;
                parser->cdata_match = 0U;
            } else if (dxml_is_name_start(c)) {
                parser->state = DXML_ST_DOCTYPE;
                parser->doctype_in_subset = false;
                parser->doctype_quote = '\0';
            } else {
                dxml_set_error(parser, KIRA_DXML_ERR_SYNTAX, "invalid declaration after '<!'");
                return parser->status;
            }
            break;

        case DXML_ST_COMMENT_DASH1:
            if (c == '-') {
                parser->state = DXML_ST_COMMENT_BODY;
                parser->dash_count = 0U;
            } else {
                dxml_set_error(parser, KIRA_DXML_ERR_SYNTAX, "expected '<!--' comment start");
                return parser->status;
            }
            break;

        case DXML_ST_COMMENT_BODY:
            if (c == '-') {
                if (parser->dash_count < 2U) {
                    parser->dash_count++;
                }
            } else if (c == '>' && parser->dash_count == 2U) {
                parser->doc->comments_skipped++;
                parser->dash_count = 0U;
                parser->state = DXML_ST_TEXT;
            } else {
                parser->dash_count = 0U;
            }
            break;

        case DXML_ST_DOCTYPE:
            if (parser->doctype_quote != '\0') {
                if (c == parser->doctype_quote) {
                    parser->doctype_quote = '\0';
                }
            } else if (c == '"' || c == '\'') {
                parser->doctype_quote = c;
            } else if (c == '[') {
                dxml_set_error(parser, KIRA_DXML_ERR_SYNTAX,
                               "DTD internal subset is not permitted");
                return parser->status;
            } else if (c == '>') {
                parser->state = DXML_ST_TEXT;
            }
            break;

        case DXML_ST_CDATA_OPEN:
            if (c == cdata_prefix[parser->cdata_match]) {
                parser->cdata_match++;
                if (parser->cdata_match == 6U) {
                    parser->state = DXML_ST_CDATA_BODY;
                    parser->bracket_count = 0U;
                }
            } else {
                dxml_set_error(parser, KIRA_DXML_ERR_SYNTAX, "invalid CDATA header");
                return parser->status;
            }
            break;

        case DXML_ST_CDATA_BODY:
            if (c == ']') {
                if (parser->bracket_count < 2U) {
                    parser->bracket_count++;
                }
            } else if (c == '>' && parser->bracket_count == 2U) {
                parser->bracket_count = 0U;
                parser->state = DXML_ST_TEXT;
            } else {
                parser->bracket_count = 0U;
            }
            break;

        case DXML_ST_OPEN_TAG_NAME:
            if (dxml_is_name_char(c)) {
                if (parser->tag_len + 1U >= sizeof(parser->tag_name)) {
                    dxml_set_error(parser, KIRA_DXML_ERR_LIMIT_EXCEEDED,
                                   "tag name length exceeded");
                    return parser->status;
                }
                parser->tag_name[parser->tag_len++] = c;
            } else if (dxml_is_ws(c)) {
                parser->state = DXML_ST_TAG_WS;
            } else if (c == '/') {
                parser->self_closing = true;
                parser->state = DXML_ST_SELF_CLOSE_GT;
            } else if (c == '>') {
                if (dxml_handle_open_tag(parser) != KIRA_DXML_OK) {
                    return parser->status;
                }
                parser->state = DXML_ST_TEXT;
            } else {
                dxml_set_error(parser, KIRA_DXML_ERR_SYNTAX, "invalid character in tag name");
                return parser->status;
            }
            break;

        case DXML_ST_TAG_WS:
            if (dxml_is_ws(c)) {
                /* skip whitespace */
            } else if (c == '>') {
                if (dxml_handle_open_tag(parser) != KIRA_DXML_OK) {
                    return parser->status;
                }
                parser->state = DXML_ST_TEXT;
            } else if (c == '/') {
                parser->self_closing = true;
                parser->state = DXML_ST_SELF_CLOSE_GT;
            } else if (dxml_is_name_start(c)) {
                parser->attr_name[0] = c;
                parser->attr_name_len = 1U;
                parser->attr_val_len = 0U;
                parser->state = DXML_ST_ATTR_NAME;
            } else {
                dxml_set_error(parser, KIRA_DXML_ERR_SYNTAX, "invalid character in tag attributes");
                return parser->status;
            }
            break;

        case DXML_ST_SELF_CLOSE_GT:
            if (c == '>') {
                if (dxml_handle_open_tag(parser) != KIRA_DXML_OK) {
                    return parser->status;
                }
                parser->state = DXML_ST_TEXT;
            } else {
                dxml_set_error(parser, KIRA_DXML_ERR_SYNTAX, "expected '>' after '/'");
                return parser->status;
            }
            break;

        case DXML_ST_ATTR_NAME:
            if (dxml_is_name_char(c)) {
                if (parser->attr_name_len + 1U >= sizeof(parser->attr_name)) {
                    dxml_set_error(parser, KIRA_DXML_ERR_LIMIT_EXCEEDED,
                                   "attribute name length exceeded");
                    return parser->status;
                }
                parser->attr_name[parser->attr_name_len++] = c;
            } else if (c == '=') {
                parser->state = DXML_ST_ATTR_EQ;
            } else if (dxml_is_ws(c)) {
                parser->state = DXML_ST_ATTR_AFTER_NAME;
            } else {
                dxml_set_error(parser, KIRA_DXML_ERR_SYNTAX, "invalid character in attribute name");
                return parser->status;
            }
            break;

        case DXML_ST_ATTR_AFTER_NAME:
            if (dxml_is_ws(c)) {
                /* skip */
            } else if (c == '=') {
                parser->state = DXML_ST_ATTR_EQ;
            } else {
                dxml_set_error(parser, KIRA_DXML_ERR_SYNTAX, "expected '=' after attribute name");
                return parser->status;
            }
            break;

        case DXML_ST_ATTR_EQ:
            if (dxml_is_ws(c)) {
                /* skip */
            } else if (c == '"' || c == '\'') {
                parser->quote_char = c;
                parser->attr_val_len = 0U;
                parser->in_entity = false;
                parser->entity_len = 0U;
                parser->state = DXML_ST_ATTR_VAL;
            } else {
                dxml_set_error(parser, KIRA_DXML_ERR_SYNTAX, "expected quote for attribute value");
                return parser->status;
            }
            break;

        case DXML_ST_ATTR_VAL:
            if (parser->in_entity) {
                if (c == ';') {
                    if (!dxml_decode_entity(parser)) {
                        return parser->status;
                    }
                    parser->in_entity = false;
                    parser->entity_len = 0U;
                } else if (c == parser->quote_char) {
                    /* Unterminated entity before closing quote: flush literally */
                    size_t k;
                    if (!dxml_append_attr_val_char(parser, '&')) {
                        return parser->status;
                    }
                    for (k = 0U; k < parser->entity_len; k++) {
                        if (!dxml_append_attr_val_char(parser, parser->entity_buf[k])) {
                            return parser->status;
                        }
                    }
                    parser->in_entity = false;
                    parser->entity_len = 0U;
                    dxml_commit_attr(parser);
                    parser->state = DXML_ST_TAG_WS;
                } else {
                    if (parser->entity_len + 1U >= sizeof(parser->entity_buf)) {
                        dxml_set_error(parser, KIRA_DXML_ERR_LIMIT_EXCEEDED,
                                       "entity reference length exceeded");
                        return parser->status;
                    }
                    parser->entity_buf[parser->entity_len++] = c;
                }
            } else if (c == parser->quote_char) {
                dxml_commit_attr(parser);
                parser->state = DXML_ST_TAG_WS;
            } else if (c == '&') {
                parser->in_entity = true;
                parser->entity_len = 0U;
            } else {
                if (!dxml_append_attr_val_char(parser, c)) {
                    return parser->status;
                }
            }
            break;

        case DXML_ST_CLOSE_TAG_NAME:
            if (dxml_is_name_char(c)) {
                if (parser->tag_len + 1U >= sizeof(parser->tag_name)) {
                    dxml_set_error(parser, KIRA_DXML_ERR_LIMIT_EXCEEDED,
                                   "closing tag name length exceeded");
                    return parser->status;
                }
                parser->tag_name[parser->tag_len++] = c;
            } else if (dxml_is_ws(c)) {
                if (parser->tag_len == 0U) {
                    dxml_set_error(parser, KIRA_DXML_ERR_SYNTAX, "empty closing tag");
                    return parser->status;
                }
                parser->state = DXML_ST_CLOSE_TAG_WS;
            } else if (c == '>') {
                if (parser->tag_len == 0U) {
                    dxml_set_error(parser, KIRA_DXML_ERR_SYNTAX, "empty closing tag");
                    return parser->status;
                }
                if (dxml_handle_close_tag(parser) != KIRA_DXML_OK) {
                    return parser->status;
                }
                parser->state = DXML_ST_TEXT;
            } else {
                dxml_set_error(parser, KIRA_DXML_ERR_SYNTAX, "invalid character in closing tag");
                return parser->status;
            }
            break;

        case DXML_ST_CLOSE_TAG_WS:
            if (dxml_is_ws(c)) {
                /* skip */
            } else if (c == '>') {
                if (dxml_handle_close_tag(parser) != KIRA_DXML_OK) {
                    return parser->status;
                }
                parser->state = DXML_ST_TEXT;
            } else {
                dxml_set_error(parser, KIRA_DXML_ERR_SYNTAX, "expected '>' in closing tag");
                return parser->status;
            }
            break;
        }
    }

    return KIRA_DXML_OK;
}

kira_dxml_status_t kira_dxml_parser_finish(kira_dxml_parser_t *parser) {
    if (parser == NULL || parser->doc == NULL) {
        return KIRA_DXML_ERR_INVALID_ARG;
    }
    if (parser->status != KIRA_DXML_OK) {
        return parser->status;
    }

    if (parser->state == DXML_ST_COMMENT_BODY || parser->state == DXML_ST_COMMENT_DASH1) {
        dxml_set_error(parser, KIRA_DXML_ERR_UNCLOSED_COMMENT, "unclosed XML comment at EOF");
        return parser->status;
    }
    if (parser->state == DXML_ST_PI) {
        dxml_set_error(parser, KIRA_DXML_ERR_UNCLOSED_PI, "unclosed processing instruction at EOF");
        return parser->status;
    }
    if (parser->state != DXML_ST_TEXT) {
        dxml_set_error(parser, KIRA_DXML_ERR_UNCLOSED_TAG, "unclosed tag at EOF");
        return parser->status;
    }
    if (parser->depth != 0U) {
        dxml_set_error(parser, KIRA_DXML_ERR_UNCLOSED_TAG, "unclosed XML element at EOF");
        return parser->status;
    }

    return KIRA_DXML_OK;
}

kira_dxml_status_t kira_dxml_parse(const char *xml,
                                   size_t len,
                                   kira_dxml_doc_t *doc) {
    kira_dxml_parser_t parser;
    kira_dxml_status_t st;

    if (xml == NULL || doc == NULL) {
        return KIRA_DXML_ERR_INVALID_ARG;
    }

    st = kira_dxml_parser_init(&parser, doc);
    if (st != KIRA_DXML_OK) {
        return st;
    }
    st = kira_dxml_parser_feed(&parser, xml, len);
    if (st != KIRA_DXML_OK) {
        return st;
    }
    return kira_dxml_parser_finish(&parser);
}

const kira_dxml_interface_t *kira_dxml_find_interface(const kira_dxml_doc_t *doc,
                                                      const char *name) {
    size_t i;
    if (doc == NULL || name == NULL) {
        return NULL;
    }
    for (i = 0U; i < doc->interface_count; i++) {
        if (strcmp(doc->interfaces[i].name, name) == 0) {
            return &doc->interfaces[i];
        }
    }
    return NULL;
}

const kira_dxml_member_t *kira_dxml_find_member(const kira_dxml_interface_t *iface,
                                                const char *name) {
    size_t i;
    if (iface == NULL || name == NULL) {
        return NULL;
    }
    for (i = 0U; i < iface->member_count; i++) {
        if (strcmp(iface->members[i].name, name) == 0) {
            return &iface->members[i];
        }
    }
    return NULL;
}

const kira_dxml_member_t *kira_dxml_find_member_by_kind(const kira_dxml_interface_t *iface,
                                                        const char *name,
                                                        kira_dxml_member_kind_t kind) {
    size_t i;
    if (iface == NULL || name == NULL) {
        return NULL;
    }
    for (i = 0U; i < iface->member_count; i++) {
        if (iface->members[i].kind == kind &&
            strcmp(iface->members[i].name, name) == 0) {
            return &iface->members[i];
        }
    }
    return NULL;
}

const char *kira_dxml_status_str(kira_dxml_status_t status) {
    switch (status) {
    case KIRA_DXML_OK:
        return "OK";
    case KIRA_DXML_ERR_INVALID_ARG:
        return "INVALID_ARG";
    case KIRA_DXML_ERR_SYNTAX:
        return "SYNTAX_ERROR";
    case KIRA_DXML_ERR_UNCLOSED_TAG:
        return "UNCLOSED_TAG";
    case KIRA_DXML_ERR_UNCLOSED_COMMENT:
        return "UNCLOSED_COMMENT";
    case KIRA_DXML_ERR_UNCLOSED_PI:
        return "UNCLOSED_PI";
    case KIRA_DXML_ERR_MISMATCHED_TAG:
        return "MISMATCHED_TAG";
    case KIRA_DXML_ERR_LIMIT_EXCEEDED:
        return "LIMIT_EXCEEDED";
    case KIRA_DXML_ERR_TRUNCATED:
        return "TRUNCATED";
    default:
        return "UNKNOWN";
    }
}

const char *kira_dxml_member_kind_str(kira_dxml_member_kind_t kind) {
    switch (kind) {
    case KIRA_DXML_MEMBER_METHOD:
        return "method";
    case KIRA_DXML_MEMBER_SIGNAL:
        return "signal";
    case KIRA_DXML_MEMBER_REQUEST:
        return "request";
    case KIRA_DXML_MEMBER_EVENT:
        return "event";
    default:
        return "unknown";
    }
}

const char *kira_dxml_parser_error(const kira_dxml_parser_t *parser) {
    if (parser == NULL) {
        return "null parser";
    }
    return parser->error_msg;
}
