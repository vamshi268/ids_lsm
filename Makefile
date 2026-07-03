obj-y += myids.o

# Header file location
ccflags-y += -I$(src)/include

# Source files
myids-y := \
        src/myids_main.o \
        src/profile.o \
        src/event.o \
        src/risk.o \
        src/hooks.o
