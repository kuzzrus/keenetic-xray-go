package main

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/kuzzrus/keenetic-xray-go/internal/atomicfile"
	"github.com/kuzzrus/keenetic-xray-go/internal/mcpstate"
)

func cmdMCP(args []string) error {
	if len(args) == 0 {
		args = []string{"status"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	d := mcpstate.For(configPath())
	var secret string
	if args[0] == "token" {
		if len(args) != 1 {
			return errors.New("mcp token принимает только вызов без аргументов")
		}
		secret = mcpstate.Token()
		args = []string{"token", mcpstate.Hash(secret)}
	}
	out, err := d.Control(ctx, args)
	if err != nil {
		return err
	}
	if secret != "" {
		path := d.Path("local-token")
		if err := atomicfile.Write(path, []byte(secret+"\n"), 0600); err != nil {
			return err
		}
		fmt.Println("Новый токен сохранён в", path, "(0600). Перенесите его в хранилище секретов и удалите файл.")
	}
	fmt.Println(out)
	return nil
}
