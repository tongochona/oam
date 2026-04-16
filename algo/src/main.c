#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>

#include "srv6_oam.h"
#include "utils.h"

int main(int argc, char *argv[])
{
    char *command = NULL;
    char *src_ip = NULL;
    char *dst_ip = NULL;
    char *segments[MAX_SEGMENTS] = {};
    char *segments_inverted[MAX_SEGMENTS] = {};
    int num_segments = 0;
    int num_pings = 0;
    bool oflag = false;

    parse_argv(argc, argv, &command, &src_ip, &dst_ip, segments, &num_segments, &num_pings, &oflag);

    segments_inverted[0] = dst_ip;

    for (int i = 0; i < num_segments; i++)
    {
        segments_inverted[i + 1] = segments[num_segments - i - 1];
    }

    if (command != NULL)
    {
        if (strcmp(command, "ping") == 0)
        {
            srv6_ping(src_ip, dst_ip, segments_inverted, num_segments + 1, num_pings, oflag);
        }
        else if (strcmp(command, "trace") == 0)
        {
            srv6_traceroute(src_ip, dst_ip, segments_inverted, num_segments + 1, oflag);
        }
    }

    return 0;
}