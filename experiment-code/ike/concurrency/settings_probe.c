/* Read effective logger settings using the locked strongSwan parser.
 * Build with matching installed/source headers; never replace daemon/library. */
#include <config.h>
#include <stdio.h>
#include <stdlib.h>
#include <library.h>
#include <settings/settings.h>

int main(int argc, char **argv)
{
    settings_t *s;
    char *kinds[] = {"filelog", "syslog"};
    if (argc != 2 && argc != 3)
    {
        fputs("one settings-file argument required\n", stderr);
        return 2;
    }
    /* The actual parser references the global library object (lib->conf),
     * and library_init also initializes arrays, threading and printf hooks.
     * No plugin is loaded, daemon contacted or configuration written here. */
    if (!library_init(argv[1], "charon"))
    {
        fputs("settings parse failed\n", stderr);
        library_deinit();
        return 2;
    }
    s = lib->settings;
    if (argc == 3)
    {
        printf("reuse_ikesa=%s\n", s->get_bool(s, "charon.reuse_ikesa", TRUE) ? "yes" : "no");
        library_deinit();
        return 0;
    }
    for (int i = 0; i < 2; i++)
    {
        char *name, *key, *value;
        enumerator_t *sections = s->create_section_enumerator(s, "charon.%s", kinds[i]);
        while (sections->enumerate(sections, &name))
        {
            printf("%s\t%s\t@section\t1\n", kinds[i], name);
            enumerator_t *keys = s->create_key_value_enumerator(s, "charon.%s.%s", kinds[i], name);
            while (keys->enumerate(keys, &key, &value))
                printf("%s\t%s\t%s\t%s\n", kinds[i], name, key, value ? value : "");
            keys->destroy(keys);
        }
        sections->destroy(sections);
    }
    library_deinit();
    return 0;
}
