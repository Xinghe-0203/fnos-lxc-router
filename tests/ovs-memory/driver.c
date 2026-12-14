/* Offline protocol check only. Link against OVS 3.5.0's test libraries.
 * Input: one JSON transact params array per line. No daemon or socket. */
#include <config.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "openvswitch/json.h"
#include "ovsdb/ovsdb.h"
#include "ovsdb/storage.h"
#include "ovsdb-error.h"
#include "util.h"

int main(int argc, char **argv) {
    if (argc != 2) return 2;
    set_program_name(argv[0]);
    struct json *spec = json_from_file(argv[1]);
    if (!spec || spec->type != JSON_OBJECT) return 2;
    struct ovsdb_schema *schema = NULL;
    struct ovsdb_error *err = ovsdb_schema_from_json(spec, &schema);
    json_destroy(spec);
    if (err) {
        ovsdb_error_destroy(err);
        return 3;
    }
    struct ovsdb *db = ovsdb_create(schema, ovsdb_storage_create_unbacked(NULL));
    char buf[65536];
    while (fgets(buf, sizeof buf, stdin)) {
        if (!strchr(buf, '\n')) return 4;
        struct json *params = json_from_string(buf);
        if (!params || params->type != JSON_ARRAY) return 5;
        struct json *result = ovsdb_execute(db, NULL, params, false, NULL, NULL, 0, NULL);
        char *line = json_to_string(result, JSSF_SORT);
        puts(line);
        fflush(stdout);
        free(line);
        json_destroy(params);
        json_destroy(result);
    }
    ovsdb_destroy(db);
    return ferror(stdin) ? 1 : 0;
}
