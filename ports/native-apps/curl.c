#include "dos_runtime.h"

struct parsed_url {
    char host[64];
    char path[256];
    uint16_t port;
};

static int append(char *buffer, size_t capacity, size_t *length, const char *value)
{
    size_t source_length = dos_strlen(value);
    if (*length + source_length >= capacity) return 0;
    for (size_t i = 0; i < source_length; i++) buffer[(*length)++] = value[i];
    buffer[*length] = 0;
    return 1;
}

static int parse_url(const char *url, struct parsed_url *output)
{
    const char *cursor;
    size_t host_length = 0;
    size_t path_length = 0;
    char port_text[6];
    size_t port_length = 0;
    if (dos_starts_with(url, "https://")) return -2;
    if (!dos_starts_with(url, "http://")) return -1;
    cursor = url + 7;
    while (*cursor != 0 && *cursor != '/' && *cursor != ':')
    {
        if (host_length + 1 >= sizeof(output->host)) return 0;
        output->host[host_length++] = *cursor++;
    }
    if (host_length == 0) return 0;
    output->host[host_length] = 0;
    output->port = 80;
    if (*cursor == ':')
    {
        cursor++;
        while (*cursor >= '0' && *cursor <= '9')
        {
            if (port_length + 1 >= sizeof(port_text)) return 0;
            port_text[port_length++] = *cursor++;
        }
        port_text[port_length] = 0;
        if (!dos_parse_u16(port_text, &output->port) || output->port == 0) return 0;
    }
    if (*cursor == 0) return dos_copy(output->path, sizeof(output->path), "/");
    if (*cursor != '/') return 0;
    while (*cursor != 0)
    {
        if (path_length + 1 >= sizeof(output->path)) return 0;
        output->path[path_length++] = *cursor++;
    }
    output->path[path_length] = 0;
    return 1;
}

int main(int argc, char **argv)
{
    struct parsed_url url;
    uint8_t answer[8];
    struct dos_sockaddr_in address;
    char request[512];
    char response[4096];
    size_t request_length = 0;
    long descriptor;
    long result;
    int headers_only = 0;
    const char *url_text;

    if (argc == 3 && dos_strcmp(argv[1], "-I") == 0) { headers_only = 1; url_text = argv[2]; }
    else if (argc == 2) url_text = argv[1];
    else { dos_print_error("usage: curl [-I] http://HOST[:PORT]/PATH\n"); return 2; }

    result = parse_url(url_text, &url);
    if (result == -2)
    {
        dos_print_error("curl: HTTPS requires the not-yet-installed TLS provider\n");
        return 4;
    }
    if (result <= 0) { dos_print_error("curl: invalid or unsupported URL\n"); return 2; }
    result = dos_platform_call(DOS_PLATFORM_DNS_IPV4, (unsigned long)url.host,
        dos_strlen(url.host), (unsigned long)answer, 0, 0, 0);
    if (result < 0) { dos_print_error("curl: DNS resolution failed\n"); return 6; }

    descriptor = dos_call3(DOS_SYS_SOCKET, DOS_AF_INET, DOS_SOCK_STREAM, DOS_IPPROTO_TCP);
    if (descriptor < 0) { dos_print_error("curl: socket creation failed\n"); return 7; }
    for (size_t i = 0; i < sizeof(address); i++) ((uint8_t *)&address)[i] = 0;
    address.family = DOS_AF_INET;
    address.port = dos_htons(url.port);
    ((uint8_t *)&address.address)[0] = answer[4];
    ((uint8_t *)&address.address)[1] = answer[5];
    ((uint8_t *)&address.address)[2] = answer[6];
    ((uint8_t *)&address.address)[3] = answer[7];
    result = dos_call3(DOS_SYS_CONNECT, (unsigned long)descriptor,
        (unsigned long)&address, sizeof(address));
    if (result < 0) { dos_print_error("curl: connection failed\n"); dos_call1(DOS_SYS_CLOSE, descriptor); return 7; }

    if (!append(request, sizeof(request), &request_length, headers_only ? "HEAD " : "GET ") ||
        !append(request, sizeof(request), &request_length, url.path) ||
        !append(request, sizeof(request), &request_length, " HTTP/1.1\r\nHost: ") ||
        !append(request, sizeof(request), &request_length, url.host) ||
        !append(request, sizeof(request), &request_length,
            "\r\nUser-Agent: DefenderOS-curl/0.34\r\nAccept: */*\r\nConnection: close\r\n\r\n"))
    {
        dos_print_error("curl: request exceeds bounded buffer\n");
        dos_call1(DOS_SYS_CLOSE, descriptor);
        return 2;
    }
    dos_write_all((int)descriptor, request, request_length);

    for (;;)
    {
        struct dos_pollfd poll_descriptor;
        poll_descriptor.descriptor = (int32_t)descriptor;
        poll_descriptor.events = DOS_POLLIN;
        poll_descriptor.returned_events = 0;
        result = dos_call3(DOS_SYS_POLL, (unsigned long)&poll_descriptor, 1, 5000);
        if (result <= 0) break;
        result = dos_call3(DOS_SYS_READ, (unsigned long)descriptor,
            (unsigned long)response, sizeof(response));
        if (result <= 0) break;
        dos_write_all(1, response, (size_t)result);
    }
    dos_call1(DOS_SYS_CLOSE, descriptor);
    return 0;
}
