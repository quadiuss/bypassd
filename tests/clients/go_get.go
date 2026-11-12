package main
import ("fmt"; "net/http")
func main() { r, err := http.Get("https://store.steampowered.com/"); if err != nil { fmt.Println("go ERR", err); return }; fmt.Println("go", r.StatusCode) }
