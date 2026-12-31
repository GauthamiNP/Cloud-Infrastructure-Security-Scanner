# The caller opens the port, and the module only receives the value
module "ssh" {
  source = "./open_ports"
  cidrs  = ["0.0.0.0/0"]
}
