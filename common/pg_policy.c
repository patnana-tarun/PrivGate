/*
 * pg_policy.c
 * ----------------------------------------------------------------------------
 * Built-in PrivGate policies and mask-type names (see pg_policy.h).
 *
 *   field            lenient          standard         strict
 *   VIN              keep maker code  keep maker code  mask all 17
 *   GPS              3 decimals       2 decimals       mask all digits
 *   ML detector      flag only, 0.50  mask, 0.50       mask, 0.30
 *   TLS payloads     keep             keep             wipe
 *   CAN unknown ids  keep             keep             wipe (allow-list)
 *
 * Passwords, tokens, e-mails, phones, cards and ids are masked by every
 * policy. Pure C99, no OS calls.
 * ----------------------------------------------------------------------------
 */
#include <ctype.h>
#include <string.h>
#include "pg_policy.h"

static const pg_policy_t builtin_policies[PG_POLICY_COUNT] = {
    { PG_POLICY_LENIENT,  PG_VIN_KEEP_WMI, 3,               PG_ML_FLAG_ONLY, 0.50, 0, 0 },
    { PG_POLICY_STANDARD, PG_VIN_KEEP_WMI, 2,               PG_ML_MASK,      0.50, 0, 0 },
    { PG_POLICY_STRICT,   PG_VIN_MASK_ALL, PG_GPS_MASK_ALL, PG_ML_MASK,      0.30, 1, 1 },
};

static const char *const policy_names[PG_POLICY_COUNT] = { "lenient", "standard", "strict" };

/* Copy the built-in settings; an unknown id falls back to standard. */
void pg_policy_get(pg_policy_id_t id, pg_policy_t *out)
{
    if (out == NULL) {
        return;
    }
    if ((int)id < 0 || id >= PG_POLICY_COUNT) {
        id = PG_POLICY_STANDARD;
    }
    *out = builtin_policies[id];
}

/* Case-insensitive name match; leading/trailing whitespace ignored. */
int pg_policy_parse(const char *name, pg_policy_id_t *id)
{
    if (name == NULL) {
        return -1;
    }
    while (*name != '\0' && isspace((unsigned char)*name)) {
        name++;
    }
    size_t len = strlen(name);
    while (len > 0 && isspace((unsigned char)name[len - 1])) {
        len--;
    }
    for (int index = 0; index < PG_POLICY_COUNT; index++) {
        const char *candidate = policy_names[index];
        if (strlen(candidate) != len) {
            continue;
        }
        size_t pos = 0;
        while (pos < len && tolower((unsigned char)name[pos]) == candidate[pos]) {
            pos++;
        }
        if (pos == len) {
            if (id != NULL) {
                *id = (pg_policy_id_t)index;
            }
            return 0;
        }
    }
    return -1;
}

/* "lenient" / "standard" / "strict", "?" for an unknown id. */
const char *pg_policy_name(pg_policy_id_t id)
{
    if ((int)id < 0 || id >= PG_POLICY_COUNT) {
        return "?";
    }
    return policy_names[id];
}

/* JSON names of the mask counters (part of the /dev/privgw/stats contract). */
const char *pg_mask_name(pg_mask_type_t type)
{
    static const char *const names[PG_MASK_COUNT] = {
        "password", "token", "email", "phone", "card", "vin", "gps", "id", "ai"
    };
    if ((int)type < 0 || type >= PG_MASK_COUNT) {
        return "?";
    }
    return names[type];
}
