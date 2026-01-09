import React, { useState } from "react";
import styled from "styled-components";

/* ---------- Styled Components ---------- */

const Page = styled.div`
  min-height: 100vh;
  background: linear-gradient(135deg, #f1f5f9, #e2e8f0);
  padding: 40px;
`;

const Container = styled.div`
  max-width: 1100px;
  margin: auto;
`;

const HeaderRow = styled.div`
  display: flex;
  justify-content: space-between;
  align-items: center;
  margin-bottom: 20px;
`;

const Header = styled.div`
  h1 {
    font-size: 28px;
    color: #1e293b;
  }

  p {
    color: #64748b;
    margin-top: 4px;
  }
`;

const UploadButton = styled.label`
  background: #16a34a;
  color: white;
  padding: 8px 14px;
  border-radius: 10px;
  font-size: 14px;
  cursor: pointer;

  &:hover {
    background: #15803d;
  }
`;

const HiddenInput = styled.input`
  display: none;
`;

const Card = styled.div`
  background: white;
  border-radius: 16px;
  padding: 24px;
  box-shadow: 0 10px 30px rgba(0, 0, 0, 0.08);
`;

const SearchRow = styled.div`
  display: flex;
  gap: 12px;
  margin-bottom: 20px;
`;

const SearchInput = styled.input`
  flex: 1;
  padding: 10px 14px;
  border-radius: 10px;
  border: 1px solid #cbd5f5;
  font-size: 14px;
`;

const SearchButton = styled.button`
  padding: 10px 16px;
  border-radius: 10px;
  border: none;
  background: #4f46e5;
  color: white;
  font-size: 18px;
  cursor: pointer;

  &:hover {
    background: #4338ca;
  }

  &:active {
    transform: scale(0.95);
  }
`;

const TableWrapper = styled.div`
  overflow-x: auto;
  border-radius: 12px;
  border: 1px solid #e5e7eb;
`;

const Table = styled.table`
  width: 100%;
  border-collapse: collapse;

  th {
    background: #f8fafc;
    text-align: left;
    padding: 12px;
    font-size: 13px;
    color: #475569;
  }

  td {
    padding: 12px;
    border-top: 1px solid #e5e7eb;
    font-size: 14px;
    color: #334155;
  }

  tr:hover {
    background: #f8fafc;
  }
`;

const JsonPreview = styled.pre`
  background: #0f172a;
  color: #e5e7eb;
  padding: 10px;
  border-radius: 8px;
  font-size: 12px;
  max-width: 300px;
  overflow-x: auto;
`;

/* ---------- Component ---------- */

function FileTable() {
  const [search, setSearch] = useState("");
  const [query, setQuery] = useState("");

  const [files, setFiles] = useState([
    {
      name: "users.json",
      time: "10:30 AM",
      information: "User data backup",
      jsonFile: '{ "id": 1, "name": "John" }',
    },
    {
      name: "orders.json",
      time: "11:15 AM",
      information: "Order transaction logs",
      jsonFile: '{ "orderId": 221, "amount": 500 }',
    },
  ]);

  const filteredFiles = files.filter(
    (file) =>
      file.name.toLowerCase().includes(query.toLowerCase()) ||
      file.information.toLowerCase().includes(query.toLowerCase())
  );

  const handleFileUpload = (e) => {
    const file = e.target.files[0];
    if (!file) return;

    if (file.type !== "application/json") {
      alert("Please upload a JSON file only");
      return;
    }

    const reader = new FileReader();

    reader.onload = (event) => {
      try {
        const parsed = JSON.parse(event.target.result);

        const newFile = {
          name: file.name,
          time: new Date().toLocaleTimeString(),
          information: "Uploaded JSON file",
          jsonFile: JSON.stringify(parsed, null, 2),
        };

        setFiles((prev) => [newFile, ...prev]);
      } catch {
        alert("Invalid JSON file");
      }
    };

    reader.readAsText(file);
  };

  return (
    <Page>
      <Container>
        <HeaderRow>
          <Header>
            <h1>File Management</h1>
            <p>Search and inspect stored JSON files</p>
          </Header>

         <UploadButton>
  Upload PCAP
  <HiddenInput
    type="file"
    accept=".pcap,.pcapng"
    onChange={handleFileUpload}
  />
</UploadButton>

        </HeaderRow>

        <Card>
          <SearchRow>
            <SearchInput
              placeholder="Search files..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              onKeyDown={(e) => e.key === "Enter" && setQuery(search)}
            />
            <SearchButton onClick={() => setQuery(search)}>➜</SearchButton>
          </SearchRow>

          <TableWrapper>
            <Table>
              <thead>
                <tr>
                  <th>File Name</th>
                  <th>Time</th>
                  <th>Information</th>
                  <th>JSON Preview</th>
                </tr>
              </thead>
              <tbody>
                {filteredFiles.length ? (
                  filteredFiles.map((file, index) => (
                    <tr key={index}>
                      <td>{file.name}</td>
                      <td>{file.time}</td>
                      <td>{file.information}</td>
                      <td>
                        <JsonPreview>{file.jsonFile}</JsonPreview>
                      </td>
                    </tr>
                  ))
                ) : (
                  <tr>
                    <td colSpan="4" style={{ textAlign: "center" }}>
                      No results found
                    </td>
                  </tr>
                )}
              </tbody>
            </Table>
          </TableWrapper>
        </Card>
      </Container>
    </Page>
  );
}

export default FileTable;
