AS      := as
LD      := ld
STRIP   := strip
ASFLAGS := --64
LDFLAGS := -static -nostdlib --gc-sections --build-id=none -z noexecstack

SRCS := \
	src/sys.s \
	src/keccak.s \
	src/ntt.s \
	src/poly.s \
	src/mlkem.s \
	src/audit.s \
	src/main.s

OBJS := $(patsubst src/%.s,build/%.o,$(SRCS))

.PHONY: all clean test chaos kat bench dudect cpuid verify-elf audit-ct interop-openssl

all: lattice

build:
	mkdir -p build

build/%.o: src/%.s | build
	$(AS) $(ASFLAGS) -o $@ $<

lattice: $(OBJS)
	$(LD) $(LDFLAGS) -o $@ $(OBJS)
	$(STRIP) --strip-all $@
	@ls -lh $@

test: lattice
	./lattice chaos

chaos: lattice
	./lattice chaos

kat: lattice
	./lattice kat

bench: lattice
	./lattice bench

dudect: lattice
	./lattice dudect

cpuid: lattice
	./lattice cpuid

verify-elf: lattice
	@echo "==> Auditing static x86-64 ELF posture (0 libc, NX stack, 0 RWX)..."
	@readelf -d lattice | grep -q "There is no dynamic section" && echo "PASS: Zero dynamic dependencies (0 libc)"
	@readelf -lW lattice | grep "GNU_STACK" | grep -qv "RWE" && echo "PASS: Non-executable stack (NX)"
	@! readelf -lW lattice | grep -q "RWE" && echo "PASS: Zero RWX ELF program headers"

audit-ct: build/keccak.o build/ntt.o build/poly.o build/mlkem.o
	@echo "==> Auditing cryptographic object files for forbidden variable-time div/idiv instructions..."
	@! objdump -d build/keccak.o build/ntt.o build/poly.o build/mlkem.o | grep -E '\s(i?div[bwlq]?)\s' && echo "PASS: Zero variable-time div/idiv instructions across all crypto primitives!"

interop-openssl: lattice
	@echo "==> Running live bilateral ML-KEM-768 interop with OpenSSL..."
	@if openssl list -kem-algorithms 2>/dev/null | grep -qi "ML-KEM-768"; then \
		TMPD=$$(mktemp -d); \
		trap 'rm -rf "$$TMPD"' EXIT; \
		./lattice keygen "$$TMPD/lat_ek.bin" "$$TMPD/lat_dk.bin"; \
		printf '\060\202\004\262\060\013\006\011\140\206\110\001\145\003\004\004\002\003\202\004\241\000' > "$$TMPD/lat_ek.der"; \
		cat "$$TMPD/lat_ek.bin" >> "$$TMPD/lat_ek.der"; \
		openssl pkey -inform DER -pubin -in "$$TMPD/lat_ek.der" -pubout -out "$$TMPD/lat_ek.pem" 2>/dev/null; \
		openssl pkeyutl -encap -inkey "$$TMPD/lat_ek.pem" -pubin -out "$$TMPD/ct1.bin" -secret "$$TMPD/ss1_ossl.bin"; \
		./lattice decaps "$$TMPD/lat_dk.bin" "$$TMPD/ct1.bin" "$$TMPD/ss1_lat.bin"; \
		cmp "$$TMPD/ss1_ossl.bin" "$$TMPD/ss1_lat.bin" && echo "PASS [Dir 1]: lattice-asm KeyGen -> OpenSSL Encaps -> lattice-asm Decaps == EXACT MATCH!"; \
		openssl genpkey -algorithm ML-KEM-768 -out "$$TMPD/ossl_priv.pem" 2>/dev/null; \
		openssl pkey -in "$$TMPD/ossl_priv.pem" -pubout -outform DER -out "$$TMPD/ossl_ek.der" 2>/dev/null; \
		tail -c 1184 "$$TMPD/ossl_ek.der" > "$$TMPD/ossl_ek.bin"; \
		./lattice encaps "$$TMPD/ossl_ek.bin" "$$TMPD/ct2.bin" "$$TMPD/ss2_lat.bin"; \
		openssl pkeyutl -decap -inkey "$$TMPD/ossl_priv.pem" -in "$$TMPD/ct2.bin" -secret "$$TMPD/ss2_ossl.bin"; \
		cmp "$$TMPD/ss2_lat.bin" "$$TMPD/ss2_ossl.bin" && echo "PASS [Dir 2]: OpenSSL KeyGen -> lattice-asm Encaps -> OpenSSL Decaps == EXACT MATCH!"; \
	else \
		echo "SKIP: Host OpenSSL lacks ML-KEM-768 (requires OpenSSL >= 3.5)"; \
	fi

clean:
	rm -rf build lattice
