require 'net/http'; require 'uri'
begin; r = Net::HTTP.get_response(URI('https://store.steampowered.com/')); puts "ruby #{r.code}"
rescue => e; puts "ruby ERR #{e.class}: #{e.message[0,80]}"; end
