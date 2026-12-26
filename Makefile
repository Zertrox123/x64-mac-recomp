.PHONY: all build cli scan gui release-dmg check test-unit test-smoke test-vulkan test-win64 test-win32 test-macho32 test-macho64 test-vst2 test-mono test-d3d11 test-d3d12 test-opengl test-v8 status regen-vk regen-gl dmg clean

all: build cli

build:
	@if [ "$$(uname -s)" = "Darwin" ]; then \
		test -f runtime/vulkan64_gen.inc || python3 tools/gen_vulkan64.py -o runtime/vulkan64_gen.inc; \
		test -f runtime/opengl64_gen.inc || python3 tools/gen_opengl64.py -o runtime/opengl64_gen.inc; \
		if [ -f /opt/homebrew/opt/capstone/include/capstone/capstone.h ] && [ ! -f build/libx86dec.dylib -o tools/x86dec.c -nt build/libx86dec.dylib ]; then \
			mkdir -p build && clang -O2 -shared -fPIC -I/opt/homebrew/opt/capstone/include tools/x86dec.c -L/opt/homebrew/opt/capstone/lib -lcapstone -Wl,-rpath,/opt/homebrew/opt/capstone/lib -o build/libx86dec.dylib; \
		fi; \
	fi
	@echo "x64-mac-recomp ready (Vulkan + OpenGL + D3D11 + Godot 3/4 + Win64/ELF64 runtime)."

cli: build
	python3 tools/cli.py

scan: build
	python3 tools/cli.py --scan

gui: build
	mkdir -p build/x64-mac-recomp.app/Contents/MacOS
	clang -O2 -fobjc-arc -Wall -Wextra -framework Cocoa tools/mac_gui.m -o build/x64-mac-recomp.app/Contents/MacOS/x64-mac-recomp
	@printf '<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n<plist version="1.0"><dict><key>CFBundleExecutable</key><string>x64-mac-recomp</string><key>CFBundleIdentifier</key><string>com.x64macrecomp.gui</string><key>CFBundleName</key><string>x64-mac-recomp</string><key>CFBundlePackageType</key><string>APPL</string><key>NSHighResolutionCapable</key><true/></dict></plist>\n' > build/x64-mac-recomp.app/Contents/Info.plist
	@echo "Built native macOS GUI -> build/x64-mac-recomp.app"

release-dmg: build
	python3 tools/build_release_dmg.py

check: build test-unit test-smoke test-vulkan test-win64 test-win32 test-macho32 test-macho64 test-vst2 test-mono test-d3d11 test-d3d12 test-opengl test-v8

test-unit:
	python3 -m unittest discover -s tests -p "test_*.py" -v

test-smoke:
	python3 tests/run_e2e.py smoke64

test-vulkan:
	python3 tests/run_e2e.py vulkan

test-win64:
	python3 tests/run_e2e.py win64

test-win32:
	python3 tests/run_e2e.py win32

test-macho32:
	python3 tests/run_e2e.py macho32

test-macho64:
	python3 tests/run_e2e.py macho64

test-vst2:
	python3 tests/run_e2e.py vst2

test-mono:
	python3 tests/run_e2e.py mono

test-d3d11:
	python3 tests/run_e2e.py d3d11

test-d3d12:
	python3 tests/run_e2e.py d3d12

test-opengl:
	python3 tests/run_e2e.py opengl

test-v8: build
	mkdir -p build
	clang -O1 -std=gnu11 -Wall -Wextra -Wno-unused-parameter -Wno-unused-variable $(CFLAGS) -Iruntime -I/opt/homebrew/include -I/opt/homebrew/include/SDL2 \
		tests/test_v8_jsc.c runtime/runtime64.c runtime/dyn_x86_64.c runtime/libc64.c runtime/sdl2_64.c runtime/vulkan64.c runtime/opengl64.c \
		runtime/win32_64.c runtime/win32_seh.c runtime/win32_crt_extra.c runtime/win32_steam.c runtime/win32_eos.c runtime/win32_net.c runtime/win32_curl.c \
		runtime/win32_gdi.c runtime/win32_audio.c runtime/win32_godot.c runtime/win32_ucrt.c runtime/win32_compat.c runtime/win32_schannel.c runtime/hostfxr_dotnet64.c \
		runtime/cairo_pango64.c runtime/v8_jsc64.c runtime/mono_bridge64.c \
		runtime/dxbc_msl.c runtime/dxil_msl.c runtime/d3dcompiler_reflect.c runtime/d3d11_metal.m runtime/d3d12_metal.m runtime/win32_native_mac64.m \
		-L/opt/homebrew/lib -lSDL2 -Wl,-framework,Cocoa -framework Metal -framework QuartzCore \
		-framework Foundation -framework CoreGraphics -framework CoreText -framework JavaScriptCore -framework Security -lcurl -lm -lpthread -ldl $(LDFLAGS) -o build/test_v8_jsc
	clang -O1 -shared -fPIC -std=gnu11 -Wall -Wextra $(CFLAGS) tests/mock_eossdk.c -o build/libmock_eossdk.dylib
	clang -O1 -shared -fPIC -std=gnu11 -Wall -Wextra $(CFLAGS) tests/mock_steam_api.c -o build/libmock_steam_api.dylib
	ELF64_EOS_DYLIB=build/libmock_eossdk.dylib ./build/test_v8_jsc

status:
	python3 tools/gen_status.py

regen-vk:
	python3 tools/gen_vulkan64.py -o runtime/vulkan64_gen.inc

regen-gl:
	python3 tools/gen_opengl64.py -o runtime/opengl64_gen.inc

dmg: build
	@test -n "$(EXE)" || (echo "Usage: make dmg EXE=/path/to/Game.exe [DMG=out.dmg] [APP=/Applications/Game.app]" && exit 1)
	python3 tools/recomp_exe.py "$(EXE)" $(if $(DMG),--dmg "$(DMG)") $(if $(APP),--app "$(APP)")

clean:
	rm -rf build
