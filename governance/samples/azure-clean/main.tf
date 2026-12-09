provider "azurerm" {
  features {}
}

resource "azurerm_storage_account" "logs" {
  name                            = "governancedemologs"
  resource_group_name             = "governance-demo"
  location                        = "West Europe"
  account_tier                    = "Standard"
  account_replication_type        = "LRS"
  https_traffic_only_enabled      = true
  min_tls_version                 = "TLS1_2"
  allow_nested_items_to_be_public = false
  tags = {
    Owner       = "platform"
    Environment = "dev"
    CostCentre  = "demo"
    Project     = "governance"
  }
}
