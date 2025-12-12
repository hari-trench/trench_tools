import asyncio
import base64
import aiohttp

async def test_ibm_xforce():
    api_key = 'bb8976a9-64e8-4208-bc99-b94a72cefcbc'
    password = '6692b8d4-d983-46db-99bc-e13d28d0d5e1'
    
    credentials = f'{api_key}:{password}'
    encoded = base64.b64encode(credentials.encode()).decode()
    
    url = 'https://api.xforce.ibmcloud.com/ipr/8.8.8.8'
    headers = {
        'Authorization': f'Basic {encoded}',
        'Accept': 'application/json'
    }
    
    async with aiohttp.ClientSession() as session:
        async with session.get(url, headers=headers) as resp:
            print(f'Status: {resp.status}')
            if resp.status == 200:
                data = await resp.json()
                print(f'Success! Data: {data}')
            else:
                text = await resp.text()
                print(f'Error: {text}')

asyncio.run(test_ibm_xforce())
