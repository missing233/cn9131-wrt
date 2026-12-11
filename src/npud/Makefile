# Board data of npud. The daemon is built by package/npud (CMakeLists.txt).
#   make boards-check   package/npud/files/boards matches the Lua board tables
#   LUA51=<lua>         Lua interpreter
B := build
XGS := ../platform
LUA51 ?= lua
BOARDS := $(notdir $(basename $(wildcard $(XGS)/files/usr/share/platform/boards/*.lua)))

all: boards-check

# one generator for npud and switchd (switchd/tools/board2json.lua)
boards:
	rm -rf $(B)/boards && mkdir -p $(B)/boards
	for m in $(BOARDS); do $(LUA51) ../switchd/tools/board2json.lua $(XGS)/files/usr/share/platform/boards/$$m.lua > $(B)/boards/$$m.json || exit 1; done

boards-check: boards
	diff -r $(B)/boards ../../package/npud/files/boards

clean:
	rm -rf $(B)
.PHONY: all boards boards-check clean
