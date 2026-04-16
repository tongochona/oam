#include "utils.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>

double time_diff(struct timeval *start, struct timeval *end)
{
    double sec = end->tv_sec - start->tv_sec;
    double usec = end->tv_usec - start->tv_usec;
    return sec * 1000.0 + usec / 1000.0;
}

void parse_argv(int argc, char *argv[], char** command, char **src_ip, char **dst_ip, char *segments[], int *num_segments, int *num_pings, bool *oflag)
{
    for (int i = 1; i < argc; i++)
    {
        if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0)
        {
            fprintf(stderr, "Usage: %s <command> -src <source_ip> -dst <destination_ip> [via <sid1> <sid2> ...]\n", argv[0]);
            exit(0);
        }
        if (strcmp(argv[i], "ping") == 0 || strcmp(argv[i], "trace") == 0)
        {
            *command = argv[i];
        }
        else if (strcmp(argv[i], "-src") == 0 && i + 1 < argc)
        {
            *src_ip = argv[++i];
        }
        else if (strcmp(argv[i], "-dst") == 0 && i + 1 < argc)
        {
            *dst_ip = argv[++i];
        }
        else if (strcmp(argv[i], "-count") == 0 && i + 1 < argc)
        {
            *num_pings = atoi(argv[++i]);
        }
        else if (strcmp(argv[i], "via") == 0)
        {
            i++;
            while (i < argc && argv[i][0] != '-')
            {
                segments[*num_segments] = argv[i];
                (*num_segments)++;
                i++;
            }
            i--;
        }
        else if(strcmp(argv[i], "oflag") == 0)
        {
            *oflag = true;
        }
        else
        {
            fprintf(stderr, "Usage: %s <command> -src <source_ip> -dst <destination_ip> [-segment-list <sid1> <sid2> ...]\n", argv[0]);
            exit(1);
        }
    }
}