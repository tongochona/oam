#ifndef UTILS_H
#define UTILS_H

#include <stdbool.h>
#include <stdint.h>
#include <sys/time.h>

double time_diff(struct timeval *start, struct timeval *end);

void parse_argv(int argc, char *argv[], char** command, char **src_ip, char **dst_ip, char *segments[], int *num_segments, int *num_pings, bool *oflag);

#endif /* UTILS_H */