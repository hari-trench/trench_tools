import pandas as pd
import docx
from typing import List, Tuple
from .ip_extractor import IPExtractor

class FileParser:
    """Parse various file formats and extract IP addresses"""
    
    @staticmethod
    def parse_csv(file_content: bytes) -> Tuple[List[str], List[str]]:
        """Parse CSV file and extract IPs"""
        try:
            # Try different encodings
            for encoding in ['utf-8', 'latin-1', 'iso-8859-1']:
                try:
                    df = pd.read_csv(pd.io.common.BytesIO(file_content), encoding=encoding)
                    break
                except:
                    continue
            
            # Convert all cells to string and join
            text = ' '.join(df.astype(str).values.flatten())
            return IPExtractor.extract_ips_from_text(text)
        except Exception as e:
            raise Exception(f"Error parsing CSV: {str(e)}")
    
    @staticmethod
    def parse_excel(file_content: bytes) -> Tuple[List[str], List[str]]:
        """Parse Excel file and extract IPs"""
        try:
            # Read all sheets
            excel_file = pd.io.common.BytesIO(file_content)
            dfs = pd.read_excel(excel_file, sheet_name=None)
            
            # Combine all sheets
            all_text = []
            for sheet_name, df in dfs.items():
                all_text.append(' '.join(df.astype(str).values.flatten()))
            
            text = ' '.join(all_text)
            return IPExtractor.extract_ips_from_text(text)
        except Exception as e:
            raise Exception(f"Error parsing Excel: {str(e)}")
    
    @staticmethod
    def parse_docx(file_content: bytes) -> Tuple[List[str], List[str]]:
        """Parse DOCX file and extract IPs"""
        try:
            doc = docx.Document(pd.io.common.BytesIO(file_content))
            
            # Extract text from paragraphs
            text_parts = []
            for paragraph in doc.paragraphs:
                text_parts.append(paragraph.text)
            
            # Extract text from tables
            for table in doc.tables:
                for row in table.rows:
                    for cell in row.cells:
                        text_parts.append(cell.text)
            
            text = ' '.join(text_parts)
            return IPExtractor.extract_ips_from_text(text)
        except Exception as e:
            raise Exception(f"Error parsing DOCX: {str(e)}")
    
    @staticmethod
    def parse_txt(file_content: bytes) -> Tuple[List[str], List[str]]:
        """Parse TXT file and extract IPs"""
        try:
            # Try different encodings
            for encoding in ['utf-8', 'latin-1', 'iso-8859-1']:
                try:
                    text = file_content.decode(encoding)
                    break
                except:
                    continue
            
            return IPExtractor.extract_ips_from_text(text)
        except Exception as e:
            raise Exception(f"Error parsing TXT: {str(e)}")
    
    @staticmethod
    def parse_file(filename: str, file_content: bytes) -> dict:
        """
        Parse file based on extension and extract IPs
        Returns dict with ipv4, ipv6, total count
        """
        extension = filename.lower().split('.')[-1]
        
        ipv4_list = []
        ipv6_list = []
        
        if extension == 'csv':
            ipv4_list, ipv6_list = FileParser.parse_csv(file_content)
        elif extension in ['xlsx', 'xls']:
            ipv4_list, ipv6_list = FileParser.parse_excel(file_content)
        elif extension == 'docx':
            ipv4_list, ipv6_list = FileParser.parse_docx(file_content)
        elif extension == 'txt':
            ipv4_list, ipv6_list = FileParser.parse_txt(file_content)
        else:
            raise Exception(f"Unsupported file format: {extension}")
        
        return {
            "ipv4": ipv4_list,
            "ipv6": ipv6_list,
            "total": len(ipv4_list) + len(ipv6_list),
            "all_ips": ipv4_list + ipv6_list
        }
