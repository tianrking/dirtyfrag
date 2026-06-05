# Compatibility wrapper. The canonical build system is CMake.

CMAKE_PRESET ?= linux-debug
BUILD_PRESET ?= debug

.PHONY: all configure build check docs clean distclean help

all: build

configure:
	cmake --preset $(CMAKE_PRESET)

build: configure
	cmake --build --preset $(BUILD_PRESET)

check: build
	ctest --preset $(BUILD_PRESET)

docs: configure
	cmake --build --preset $(BUILD_PRESET) --target project-docs

clean:
	@if [ -d build ]; then cmake --build --preset $(BUILD_PRESET) --target clean; fi

distclean:
	rm -rf build

help:
	@printf '%s\n' \
		'CMake is the canonical build system:' \
		'  cmake --preset linux-debug' \
		'  cmake --build --preset debug' \
		'  ctest --preset debug' \
		'' \
		'Compatibility wrapper targets:' \
		'  make configure   run cmake configure preset' \
		'  make build       build using the selected build preset' \
		'  make check       build and run CTest' \
		'  make docs        list documentation files' \
		'  make clean       clean selected build tree' \
		'  make distclean   remove all CMake build trees'
