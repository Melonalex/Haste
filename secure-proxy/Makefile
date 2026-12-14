CXX      := g++
CXXFLAGS := -std=c++20 -O2 -g -Wall -Wextra -pthread -Isrc
LDFLAGS  := -pthread

SRCS := $(wildcard src/*.cpp src/net/*.cpp src/http/*.cpp)
OBJS := $(SRCS:.cpp=.o)
TARGET := proxy

all: $(TARGET)

$(TARGET): $(OBJS)
	$(CXX) $(OBJS) -o $@ $(LDFLAGS)

%.o: %.cpp
	$(CXX) $(CXXFLAGS) -c $< -o $@

clean:
	rm -f $(OBJS) $(TARGET)

.PHONY: all clean
