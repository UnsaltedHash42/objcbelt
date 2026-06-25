CC       = clang
CFLAGS   = -fobjc-arc -Wall -Wno-deprecated-declarations -O2
SRC      = $(wildcard src/*.m src/modules/*.m)
FRAMEWORKS = -framework Foundation -framework CoreFoundation -framework IOKit \
             -framework SystemConfiguration -framework Security -framework CoreWLAN \
             -framework AppKit -framework CoreGraphics \
             -framework OpenDirectory -framework DiskArbitration
LIBS     = -lsqlite3
TARGET   = objcbelt

$(TARGET): $(SRC)
	$(CC) $(CFLAGS) $(SRC) $(FRAMEWORKS) $(LIBS) -o $(TARGET)

clean:
	rm -f $(TARGET)
	rm -rf objcbelt_results_*

.PHONY: clean
