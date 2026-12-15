CC = gcc
CFLAGS = -Wall -Wimplicit-function-declaration -I../netguard/include
SANITIZERS = -fsanitize=address,undefined -fno-sanitize-recover=undefined -fno-omit-frame-pointer -g

# Override to run the split and fuzz tests against another parser version, e.g. make test_tls_split TLS_PARSER=/path/to/tls_parser.c
TLS_PARSER ?= ../netguard/tls_parser.c

SRC = test_tls.c stubs.c ../netguard/tls_parser.c
OBJ = $(SRC:.c=.o)
EXECUTABLE = test_tls
SPLIT_EXECUTABLE = test_tls_split
FUZZ_EXECUTABLE = test_tls_fuzz
TCP_WINDOW_EXECUTABLE = test_tcp_window
PACKET_HEADERS_EXECUTABLE = test_packet_headers
DNS_SESSION_EXECUTABLE = test_dns_session
TCP_QUEUE_EXECUTABLE = test_tcp_queue
RUN_GUARD_EXECUTABLE = test_run_guard

all: $(EXECUTABLE) $(SPLIT_EXECUTABLE) $(FUZZ_EXECUTABLE) $(TCP_WINDOW_EXECUTABLE) $(PACKET_HEADERS_EXECUTABLE) $(DNS_SESSION_EXECUTABLE) $(TCP_QUEUE_EXECUTABLE) $(RUN_GUARD_EXECUTABLE)

$(EXECUTABLE): $(OBJ)
	$(CC) $(CFLAGS) $(OBJ) -o $@ $(LDFLAGS)

# Built from sources (not the shared objects) so the parser is instrumented by the sanitizers
$(SPLIT_EXECUTABLE): test_tls_split.c client_hellos.h stubs.c $(TLS_PARSER)
	$(CC) $(CFLAGS) $(SANITIZERS) test_tls_split.c stubs.c $(TLS_PARSER) -o $@ $(LDFLAGS)

$(FUZZ_EXECUTABLE): test_tls_fuzz.c client_hellos.h stubs.c $(TLS_PARSER)
	$(CC) $(CFLAGS) $(SANITIZERS) test_tls_fuzz.c stubs.c $(TLS_PARSER) -o $@ $(LDFLAGS)

$(TCP_WINDOW_EXECUTABLE): test_tcp_window.c ../netguard/include/tcp_window.h
	$(CC) $(CFLAGS) $(SANITIZERS) test_tcp_window.c -o $@ $(LDFLAGS)

$(PACKET_HEADERS_EXECUTABLE): test_packet_headers.c ../netguard/include/packet_headers.h
	$(CC) $(CFLAGS) $(SANITIZERS) test_packet_headers.c -o $@ $(LDFLAGS)

$(DNS_SESSION_EXECUTABLE): test_dns_session.c ../netguard/include/dns_session.h ../netguard/include/udp.h
	$(CC) $(CFLAGS) $(SANITIZERS) test_dns_session.c -o $@ $(LDFLAGS)

$(TCP_QUEUE_EXECUTABLE): test_tcp_queue.c ../netguard/tcp_queue.c ../netguard/include/tcp_queue.h
	$(CC) $(CFLAGS) $(SANITIZERS) test_tcp_queue.c ../netguard/tcp_queue.c -o $@ $(LDFLAGS)

$(RUN_GUARD_EXECUTABLE): test_run_guard.c ../netguard/include/run_guard.h
	$(CC) $(CFLAGS) $(SANITIZERS) test_run_guard.c -o $@ -lpthread $(LDFLAGS)

# Not a dependency of the build on purpose: the fixtures depend on the local OpenSSL version
fixtures:
	python3 -I gen_client_hellos.py > client_hellos.h

%.o: %.c
	$(CC) $(CFLAGS) -c $< -o $@

clean:
	rm -rf $(OBJ) $(EXECUTABLE) $(SPLIT_EXECUTABLE) $(FUZZ_EXECUTABLE) $(TCP_WINDOW_EXECUTABLE) $(PACKET_HEADERS_EXECUTABLE) $(DNS_SESSION_EXECUTABLE) $(TCP_QUEUE_EXECUTABLE) $(RUN_GUARD_EXECUTABLE) *.dSYM

.PHONY: all clean fixtures
