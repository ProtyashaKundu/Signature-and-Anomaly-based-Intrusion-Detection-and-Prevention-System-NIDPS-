
CXX = g++
CXXFLAGS = -Wall -std=c++11
LDFLAGS = -lpcap -pthread
TARGET = nidps
SRCS = frontend.cpp backend.cpp
HEADERS = nidps.h 

all: $(TARGET)

$(TARGET): $(SRCS) $(HEADERS)
	$(CXX) $(CXXFLAGS) -o $(TARGET) $(SRCS) $(LDFLAGS)

clean:
	rm -f $(TARGET) ids.log
