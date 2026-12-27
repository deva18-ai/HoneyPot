import sys
with open('C:\Projects\HoneyPot\dashboard\src\services\api.ts', 'r') as f:
    content = f.read()

# Add register method after login method
register_method = '''

  async register(email: string, username: string, password: string): Promise<Token> {
    const response = await this.client.post<Token>('/auth/register', {
      email,
      username,
      password,
    });
    
    this.setTokens(response.data.access_token, response.data.refresh_token);
    return response.data;
  }'''

# Find the position after the login method
login_end = content.find('''  async logout(): Promise<void> {''')
if login_end > 0:
    new_content = content[:login_end] + register_method + content[login_end:]
    with open('C:\Projects\HoneyPot\dashboard\src\services\api.ts', 'w') as f:
        f.write(new_content)
    print('API register method added')
else:
    print('Could not find login method position')