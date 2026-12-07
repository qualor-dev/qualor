export function searchBox(search) {
  return (text) => {
    search(text.trim());
  };
}
