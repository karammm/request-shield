// Test helper: runs an in-memory Redis-protocol server and prints its address.
package main

import (
	"fmt"
	"os"
	"os/signal"

	"github.com/alicebob/miniredis/v2"
)

func main() {
	mr, err := miniredis.Run()
	if err != nil {
		panic(err)
	}
	fmt.Println(mr.Addr())
	c := make(chan os.Signal, 1)
	signal.Notify(c, os.Interrupt)
	<-c
}
