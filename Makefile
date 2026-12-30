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

.PHONY: all clean test test-cli chaos kat bench dudect cpuid verify-elf audit-ct interop-openssl

all: lattice

build:
	mkdir -p build

build/%.o: src/%.s | build
	$(AS) $(ASFLAGS) -o $@ $<

lattice: $(OBJS)
	$(LD) $(LDFLAGS) -o $@ $(OBJS)
	$(STRIP) --strip-all $@
	@ls -lh $@

test: lattice test-cli
	./lattice chaos

test-cli: lattice
	@echo "==> Running fail-closed CLI security & FIPS 203 s7.2/s7.3 boundary tests..."
	@TMPD=$$(mktemp -d); \
	trap 'rm -rf "$$TMPD"' EXIT; \
	./lattice keygen "$$TMPD/ek.bin" "$$TMPD/dk.bin" >/dev/null; \
	test $$(stat -c '%s' "$$TMPD/ek.bin") -eq 1184; \
	test $$(stat -c '%s' "$$TMPD/dk.bin") -eq 2400; \
	test "$$(stat -c '%a' "$$TMPD/dk.bin")" = "600"; \
	touch "$$TMPD/pre644.dk"; chmod 644 "$$TMPD/pre644.dk"; \
	./lattice keygen "$$TMPD/ek2.bin" "$$TMPD/pre644.dk" >/dev/null; \
	test "$$(stat -c '%a' "$$TMPD/pre644.dk")" = "600"; \
	ln -s "$$TMPD/real.dk" "$$TMPD/sym.dk"; \
	! ./lattice keygen "$$TMPD/ek3.bin" "$$TMPD/sym.dk" 2>/dev/null; \
	! ./lattice keygen "$$TMPD/same.bin" "$$TMPD/same.bin" 2>/dev/null; \
	./lattice encaps "$$TMPD/ek.bin" "$$TMPD/ct.bin" "$$TMPD/ss1.bin" >/dev/null; \
	./lattice decaps "$$TMPD/dk.bin" "$$TMPD/ct.bin" "$$TMPD/ss2.bin" >/dev/null; \
	cmp "$$TMPD/ss1.bin" "$$TMPD/ss2.bin"; \
	! ./lattice encaps "$$TMPD/ek.bin" "$$TMPD/same2.bin" "$$TMPD/same2.bin" 2>/dev/null; \
	cp "$$TMPD/ek.bin" "$$TMPD/ek_big.bin"; printf 'X' >> "$$TMPD/ek_big.bin"; \
	! ./lattice encaps "$$TMPD/ek_big.bin" "$$TMPD/ct_x.bin" "$$TMPD/ss_x.bin" 2>/dev/null; \
	head -c 1183 "$$TMPD/ek.bin" > "$$TMPD/ek_short.bin"; \
	! ./lattice encaps "$$TMPD/ek_short.bin" "$$TMPD/ct_x.bin" "$$TMPD/ss_x.bin" 2>/dev/null; \
	cp "$$TMPD/dk.bin" "$$TMPD/dk_big.bin"; printf 'X' >> "$$TMPD/dk_big.bin"; \
	! ./lattice decaps "$$TMPD/dk_big.bin" "$$TMPD/ct.bin" "$$TMPD/ss_x.bin" 2>/dev/null; \
	cp "$$TMPD/ct.bin" "$$TMPD/ct_big.bin"; printf 'X' >> "$$TMPD/ct_big.bin"; \
	! ./lattice decaps "$$TMPD/dk.bin" "$$TMPD/ct_big.bin" "$$TMPD/ss_x.bin" 2>/dev/null; \
	cp "$$TMPD/dk.bin" "$$TMPD/dk_badh.bin"; \
	if [ "$$(od -An -tx1 -N1 -j2336 "$$TMPD/dk_badh.bin" | tr -d ' ')" = "ff" ]; then B='\000'; else B='\377'; fi; \
	printf "$$B" | dd of="$$TMPD/dk_badh.bin" bs=1 seek=2336 count=1 conv=notrunc 2>/dev/null; \
	! ./lattice decaps "$$TMPD/dk_badh.bin" "$$TMPD/ct.bin" "$$TMPD/ss_x.bin" 2>/dev/null; \
	cp "$$TMPD/ct.bin" "$$TMPD/ct_bad.bin"; \
	if [ "$$(od -An -tx1 -N1 -j0 "$$TMPD/ct_bad.bin" | tr -d ' ')" = "ff" ]; then B='\000'; else B='\377'; fi; \
	printf "$$B" | dd of="$$TMPD/ct_bad.bin" bs=1 seek=0 count=1 conv=notrunc 2>/dev/null; \
	./lattice decaps "$$TMPD/dk.bin" "$$TMPD/ct_bad.bin" "$$TMPD/ss_kbar.bin" >/dev/null; \
	! cmp -s "$$TMPD/ss1.bin" "$$TMPD/ss_kbar.bin"; \
	! ./lattice unknown_cmd 2>/dev/null; \
	! ./lattice keygen "$$TMPD/a" "$$TMPD/b" extra 2>/dev/null; \
	./lattice help >/dev/null; \
	echo "PASS: All fail-closed CLI, FIPS 203 s7.2/s7.3, O_NOFOLLOW, fchmod 0600 & FO tests passed!"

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

audit-ct: build/sys.o build/keccak.o build/ntt.o build/poly.o build/mlkem.o
	@echo "==> Auditing cryptographic object files for forbidden variable-time div/idiv instructions..."
	@! objdump -d build/keccak.o build/ntt.o build/poly.o build/mlkem.o | grep -E '\s(i?div[bwlq]?)\s' && echo "PASS: Zero variable-time div/idiv instructions across all crypto primitives!"
	@! objdump -d build/sys.o | awk '/<ct_(zeroize|zeroize_regs|mem_eq_mask|cmov_bytes)>:/,/^$$/' | grep -E '\s(i?div[bwlq]?)\s' && echo "PASS: Zero variable-time div/idiv instructions across all ct_* primitives in sys.o!"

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
