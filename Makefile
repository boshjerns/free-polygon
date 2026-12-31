AS       ?= as
LD       ?= ld
OBJCOPY  ?= objcopy
READELF  ?= readelf
NM       ?= nm
BUILD_DIR ?= build

BIN      := $(BUILD_DIR)/free-polygon
STRIPPED := $(BUILD_DIR)/free-polygon.stripped
SOURCES  := $(sort $(wildcard src/*.s))
OBJECTS  := $(patsubst src/%.s,$(BUILD_DIR)/%.o,$(SOURCES))

.PHONY: all check-binary clean

all: $(BIN) $(STRIPPED)

$(BUILD_DIR)/%.o: src/%.s
	@mkdir -p $(BUILD_DIR)
	$(AS) --64 -o $@ $<

$(BIN): $(OBJECTS)
	$(LD) -static -z noexecstack -z separate-code --build-id=none -o $@ $(OBJECTS)

$(STRIPPED): $(BIN)
	$(OBJCOPY) --strip-all $< $@

check-binary: all
	@$(READELF) -h $(BIN) | grep -q 'Type:[[:space:]]*EXEC' || { echo "FAIL: not a static EXEC ELF"; exit 1; }
	@! $(READELF) -lW $(BIN) | grep -Eq '^[[:space:]]*(INTERP|DYNAMIC)[[:space:]]' || { echo "FAIL: dynamic ELF headers present"; exit 1; }
	@test -z "$$($(NM) -u $(BIN))" || { echo "FAIL: undefined symbols present"; $(NM) -u $(BIN); exit 1; }
	@$(READELF) -lW $(BIN) | grep -q 'GNU_STACK' || { echo "FAIL: missing GNU_STACK header"; exit 1; }
	@! $(READELF) -lW $(BIN) | awk '/GNU_STACK/ { for (i=1; i<=NF; i++) if ($$i ~ /RWE|^E$$/) exit 0 } END { exit 1 }' || { echo "FAIL: executable stack detected"; exit 1; }
	@echo "OK: static ELF64, 0 undefined symbols, GNU_STACK non-executable"
	@echo "Assembly sources (.s): $$(printf '%s\n' $(SOURCES) | wc -l | tr -d ' ')"
	@echo "Unstripped size (bytes): $$(wc -c < $(BIN) | tr -d ' ')"
	@echo "Stripped size (bytes):   $$(wc -c < $(STRIPPED) | tr -d ' ')"

clean:
	rm -rf $(BUILD_DIR)
