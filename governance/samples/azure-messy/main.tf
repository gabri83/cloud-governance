# Synthetic source-only demo. Do not deploy.
resource "azurerm_storage_account" "public" {
  name                            = "governancedemopublic"
  resource_group_name             = "governance-demo"
  location                        = "West Europe"
  account_tier                    = "Standard"
  account_replication_type        = "LRS"
  https_traffic_only_enabled      = false
  min_tls_version                 = "TLS1_0"
  allow_nested_items_to_be_public = true
}

resource "azurerm_network_security_rule" "ssh" {
  name                        = "demo-internet-ssh"
  resource_group_name         = "governance-demo"
  network_security_group_name = "demo"
  priority                    = 100
  direction                   = "Inbound"
  access                      = "Allow"
  protocol                    = "Tcp"
  source_port_range           = "*"
  destination_port_range      = "22"
  source_address_prefix       = "*"
  destination_address_prefix  = "*"
}
