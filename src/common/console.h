#pragma once

#include <string>

#include "secure.h"

bool read_secret_line(const std::string& prompt, SecureString& out, std::string& error, bool visible = false);
bool ask_passphrase(SecureString& passphrase, std::string& error);
